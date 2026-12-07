// Isolated audit reproductions. No .env loading, network, or database access.
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const { test } = require('node:test');
const root = path.resolve(__dirname, '..');

function load(file, deps) {
  const routes = new Map();
  const router = { use() {} };
  for (const method of ['get', 'post', 'patch', 'put', 'delete']) {
    router[method] = (url, ...handlers) => routes.set(`${method} ${url}`, handlers.at(-1));
  }
  const module = { exports: {} };
  vm.runInNewContext(fs.readFileSync(path.join(root, file), 'utf8'), {
    module, exports: module.exports, console, Buffer, Date,
    process: { env: { NODE_ENV: 'production', JWT_SECRET: 'isolated-audit-only' } },
    require(name) {
      if (name === 'express') return { Router: () => router };
      if (name === 'crypto') return require('node:crypto');
      if (name.endsWith('/asyncHandler')) return fn => fn;
      if (name.endsWith('/apiError')) return class extends Error {
        constructor(status, message) { super(message); this.statusCode = status; }
      };
      if (name.endsWith('/apiResponse')) return class {
        constructor(status, data, message) { Object.assign(this, { status, data, message }); }
      };
      if (Object.hasOwn(deps, name)) return deps[name];
      throw new Error(`Unexpected dependency: ${name}`);
    }
  }, { filename: file });
  return { routes, exports: module.exports };
}
function response() {
  return { code: 200, status(code) { this.code = code; return this; },
    json(body) { this.body = body; return this; }, cookie() {} };
}
const noop = () => {};

test('completed Approved pass is accepted for another campus exit', async () => {
  const writes = [];
  const client = { release() {}, async query(sql) {
    if (sql.includes('SELECT o.*')) return { rows: [{ id: 'pass', student_id: 'student',
      outp_status: 'Approved', is_active: false, std_status: 'In' }] };
    writes.push(sql); return { rows: [], rowCount: 1 };
  }};
  const { routes } = load('hostel-backend/guard/guard.js', {
    '../db/db': { connect: async () => client }, './deviceAuth': {},
    '../middleware/guardDeviceAuth': { verifyGuardDevice: noop }
  });
  const res = response();
  await routes.get('post /record-entry')({ body: { outpass_id: 'pass', action: 'exit' },
    guardDevice: { id: 'device' } }, res);
  assert.equal(res.code, 200);
  assert.ok(writes.some(sql => sql.includes('INSERT INTO visit_log')));
});

test('attendant approval does not restrict Home outpasses', async () => {
  let updated = false;
  const client = { release() {}, async query(sql) {
    if (sql.includes('FROM authority')) return { rows: [{ hostel: 'A', hostel_id: 'a' }] };
    if (sql.includes('SELECT o.id')) {
      assert.ok(!sql.includes('outpass_type'));
      return { rows: [{ id: 'home-pass', hostel: 'A' }], rowCount: 1 };
    }
    if (sql.includes('UPDATE outpass')) {
      updated = true; return { rows: [{ outpass_type: 'Home', outp_status: 'Approved' }], rowCount: 1 };
    }
    return { rows: [], rowCount: 1 };
  }};
  const { routes } = load('hostel-backend/authority/dashboard.js', {
    '../db/db': { connect: async () => client }, '../middleware/middleware': noop,
    '../middleware/authorizeRoles': () => noop
  });
  const res = response();
  await routes.get('patch /approve/:id')({ params: { id: 'home-pass' }, body: {},
    user: { id: 'attendant', role: 'attendant', hostel: 'A' } }, res);
  assert.equal(res.code, 200); assert.equal(updated, true);
});

test('warden hostel name check can disagree with resolved hostel ID', async () => {
  let inserted;
  const { exports: helpers } = load('hostel-backend/db/hostel.js', {});
  const pool = { async query(sql, values) {
    if (sql.startsWith('SELECT id, name FROM hostel')) return { rows: [{ id: '22222222-2222-4222-8222-222222222222', name: 'B' }], rowCount: 1 };
    if (sql.startsWith('INSERT INTO authority')) inserted = values;
    return { rows: [], rowCount: 1 };
  }};
  const { routes } = load('hostel-backend/authority/authority.js', {
    '../db/db': pool, '../middleware/middleware': noop,
    '../db/hostel': helpers, bcryptjs: { genSalt: async () => 'salt', hash: async () => 'hash' }
  });
  const res = response();
  await routes.get('post /attendants')({ user: { role: 'warden', hostel: 'A' },
    body: { name: 'Injected', email: 'audit@example.invalid', password: 'test', phone: '1',
      hostel: 'A', hostel_id: '22222222-2222-4222-8222-222222222222' } }, res);
  assert.equal(res.code, 200); assert.equal(inserted[5], 'B');
});

test('rotation UPDATE reactivates an already revoked session', async () => {
  let active = false;
  const { exports: service } = load('hostel-backend/utils/sessionService.js', {
    '../db/db': { async query(sql, values) {
      assert.ok(!/WHERE[^;]*is_active\s*=\s*TRUE/i.test(sql));
      active = values[2]; return { rows: [{ id: 'session', is_active: active }] };
    } }, './redisClient': { del: async () => {}, set: async () => {} }, jsonwebtoken: {}
  });
  await service.updateSessionRefresh('session', {
    refreshTokenHash: 'new', refreshExpiresAt: new Date(), isActive: true
  });
  assert.equal(active, true);
});

test('all 500 queued records can exceed the API 100 KiB body cap', () => {
  const log = { id: '11111111-1111-4111-8111-111111111111',
    outpass_id: '22222222-2222-4222-8222-222222222222', action: 'exit',
    timestamp: new Date().toISOString(), remark: '', gate: 'Main Gate',
    studentName: 'Example Student', rollNo: '24ABC123', hostel: 'Example Hostel',
    room: '101', outpassType: 'Local', sync_status: 'PENDING' };
  assert.ok(Buffer.byteLength(JSON.stringify({ logs: Array(500).fill(log) })) > 100 * 1024);
});

test('logout trusts unsigned actor claims after signature verification fails', async () => {
  let revokedActor;
  const { routes } = load('hostel-backend/auth/logout.js', {
    jsonwebtoken: { verify() { throw new Error('invalid signature'); },
      decode() { return { id: 'victim-authority', role: 'warden' }; } },
    '../utils/sessionService': { deactivateUserSessions: async (id) => { revokedActor = id; } },
    '../utils/authHelpers': { JWT_SECRET: 'test', getCookieOptions: () => ({}) }
  });
  const res = response(); res.clearCookie = noop;
  await routes.get('post /logout')({ headers: { authorization: 'Bearer forged-token' },
    body: { allDevices: true } }, res);
  assert.equal(res.code, 200); assert.equal(revokedActor, 'victim-authority');
});
