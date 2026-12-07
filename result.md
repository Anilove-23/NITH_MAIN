# System Audit: Correctness, Features & Scalability

> **Implementation scope update (2026-10-19):** F07 is accepted behavior: attendants may approve Home and Outstation passes. F11, F14, and F20 are deferred. The audit findings below describe the code at audit time; code changes made afterward require separate verification before any score or finding can be closed.

> **Remediation status (2026-10-19):** Changes for F01–F06, F08–F10, F12–F13, F15–F19, F21, F23, F25–F26, and F28–F30 are implemented in the application code. F22 has strict fingerprint checks and one-time activation, but a browser fingerprint and locally stored token remain copyable, so true hardware binding is unresolved. F24 still depends on student-supplied academic year; F27 has partial pagination and logging improvements; F31 has a residency classification and registration link but existing day-scholar records need review. F18 records and displays replay conflicts, while the F20 reconciliation policy remains deferred. Required database migrations have not been applied, and database-backed end-to-end behavior has not been verified. Historical timestamp conversion requires confirmation of the legacy timezone.

### 1. Executive Summary & Health Score (0–100%)

- **Correctness Score: `41/100` | Feature Coverage: `56/100` | Scalability Rating: `34/100`**
- These are engineering assessments of the inspected implementation, not measured availability, test coverage, or load capacity.
- Scope: the backend, database schema and migrations, authentication clients, authority workflows, guard terminals, offline storage, sync engines, and deployment configuration.

**Top three vulnerabilities requiring immediate remediation:**

1. **Credentialed cross-origin access is granted to arbitrary Render deployments**, allowing an attacker-controlled website to act through a logged-in user’s cookies.
2. **Hostel authorization can be bypassed**, including creating attendants in another hostel and changing another hostel’s student movement records.
3. **Gate state transitions are inconsistent**, allowing completed passes to authorize another exit and dropping passes before mandatory hostel return.

Six isolated reproductions confirmed vulnerable behavior. Run them with:

```powershell
node --test audit/reproduce.cjs
```

Result: **6/6 reproductions passed**, confirming the bugs they exercise. The harness uses mocked dependencies; it does not establish database integration correctness. See [reproduce.cjs](audit/reproduce.cjs).

Production code was not changed during the audit. No production load tests or browser exploitation were performed. Deployment configuration, installed schema drift, actual query plans, and measured bundle sizes remain unverified.

### 2. Detailed Findings Matrix

**F01 — [CRITICAL] Arbitrary Render websites are trusted with authenticated browser access**

- **Component / File:** [index.js:L45–79, L87–115](hostel-backend/index.js#L45); [authHelpers.js:L45–58](hostel-backend/utils/authHelpers.js#L45).
- **Category:** Security.
- **Vulnerability / Flaw Analysis:** CORS permits every `https://*.onrender.com` origin with credentials. The CSRF middleware permits the same origins. Production cookies use `SameSite=None`. An unrelated Render deployment therefore receives the same browser trust as the legitimate applications. Merely supplying a Bearer header also skips CSRF validation, although authentication prefers cookies.
- **Proof of Concept / Failure Scenario:** A logged-in authority visits an attacker-controlled Render page. Where browser cookie policy permits, that page can fetch authority data or submit approval and management requests with `credentials: "include"`.
- **Remediation:** Use an exact deployment allowlist in both checks. Remove wildcard Render and LAN allowances in production. Remove the Bearer exemption unless authentication actually selects and validates that Bearer credential.

```js
const trustedOrigins = new Set(
  (process.env.ALLOWED_ORIGINS || "")
    .split(",")
    .map(value => value.trim())
    .filter(Boolean)
);

// Use this same predicate in CORS and CSRF validation.
function isTrustedOrigin(origin) {
  return trustedOrigins.has(origin);
}
```

For cookie-authenticated mutations, require a trusted Origin or a validated CSRF token.

---

**F02 — [HIGH] Logout accepts forged identity claims and arbitrary session IDs**

- **Component / File:** [logout.js:L18–47](hostel-backend/auth/logout.js#L18).
- **Category:** Security.
- **Vulnerability / Flaw Analysis:** Any JWT verification error falls back to `jwt.decode()`. The resulting unverified actor ID can revoke all that actor’s sessions. Separately, a supplied `sessionId` is closed without authentication or ownership verification.
- **Proof of Concept / Failure Scenario:** Submit an invalidly signed token containing a known authority ID and `{ "allDevices": true }`. The isolated reproduction confirms that `deactivateUserSessions()` receives the victim’s ID.
- **Remediation:** Authenticate logout. Derive the actor and session exclusively from verified credentials. If expired access tokens must support logout, verify their signature explicitly while ignoring expiration; never use plain decoding as authorization.

```js
const decoded = jwt.verify(token, JWT_SECRET, {
  ignoreExpiration: true
});
const session = await findSessionById(decoded.sessionId);

if (!session || session.actor_id !== decoded.id) {
  return res.status(401).json({ success: false });
}

if (req.body?.allDevices) {
  await deactivateUserSessions(session.actor_id, session.actor_type);
} else {
  await closeSession(session.id);
}
```

Do not accept a different body-supplied session without a separate ownership check.

---

**F03 — [HIGH] Signup verification can be claimed by a different browser**

- **Component / File:** [sigup.js:L91–109, L171–181, L211–219](hostel-backend/auth/sigup.js#L91).
- **Category:** Security.
- **Vulnerability / Flaw Analysis:** Successful OTP verification sets a global `is_verified` flag against the email. `/signup` requires only that email and the flag; it requires no OTP, challenge secret, or browser-bound registration grant. Verification consumption also occurs after the eligibility check, outside an atomic check-and-consume operation.
- **Proof of Concept / Failure Scenario:** After the victim verifies their email but before they finish signup, another client submits `/signup` using that email and an attacker-chosen password.
- **Remediation:** Issue a random, short-lived registration grant after OTP verification. Store only its hash, bind it to the email and challenge, and require it during signup. Consume it atomically within the student insertion transaction:

```sql
DELETE FROM signup_grant
WHERE email = $1
  AND token_hash = $2
  AND expires_at > NOW()
RETURNING email;
```

Require exactly one returned row. Add this grant table and update the signup client to supply the grant.

---

**F04 — [HIGH] Warden can create an attendant in another hostel**

- **Component / File:** [authority.js:L132–153](hostel-backend/authority/authority.js#L132); [hostel.js:L3–9](hostel-backend/db/hostel.js#L3).
- **Category:** Security.
- **Vulnerability / Flaw Analysis:** Authorization checks the supplied hostel **name**, but `findOrCreateHostel()` prioritizes the supplied hostel **ID**. The checked resource and modified resource can differ.
- **Proof of Concept / Failure Scenario:** Warden A submits `hostel: "A"` and hostel B’s UUID. The helper returns B, and the new attendant is inserted into B. Confirmed by an isolated handler reproduction.
- **Remediation:** Resolve the caller’s current hostel from the database and derive the target from that record for wardens. For chief wardens, resolve a supplied ID and reject any inconsistent name.

```js
const actor = await pool.query(
  `SELECT hostel_id FROM authority
   WHERE id = $1 AND status = 'warden' AND approved_by = true`,
  [req.user.id]
);

if (req.user.role === "warden" &&
    actor.rows[0]?.hostel_id !== req.body.hostel_id) {
  return res.status(403).json({ success: false });
}
```

Fetch the canonical name by the authorized ID; do not create hostels through this endpoint.

---

**F05 — [HIGH] Bulk movement endpoint modifies students outside the caller’s hostel**

- **Component / File:** [students.js:L711–825](hostel-backend/authority/students.js#L711).
- **Category:** Security.
- **Vulnerability / Flaw Analysis:** `/bulk-record-entry` admits wardens and attendants, but both UPDATE branches select only supplied outpass IDs and movement status. Neither resolves nor enforces hostel ownership.
- **Proof of Concept / Failure Scenario:** An attendant submits another hostel’s approved outpass ID and `action: "exit"`. The CTE changes that student’s movement state.
- **Remediation:** Resolve authorization before the transaction and include it in both UPDATE statements and the skipped-record lookup:

```sql
AND EXISTS (
  SELECT 1
  FROM students s
  WHERE s.id = o.student_id
    AND ($2::boolean OR s.hostel_id = $3::uuid)
)
```

Bind `$2` from a server-verified chief-warden role, never from the request. Cap batch size and apply the shared transition validation from F13.

---

**F06 — [HIGH] Late-return query leaks records across hostel boundaries**

- **Component / File:** [dashboard.js:L327–358](hostel-backend/authority/dashboard.js#L327).
- **Category:** Security.
- **Vulnerability / Flaw Analysis:** The predicate becomes `A OR B AND hostel = $1`. SQL evaluates it as `A OR (B AND hostel = $1)`, so every overdue student matching A bypasses hostel filtering.
- **Proof of Concept / Failure Scenario:** Warden A requests late returns while a student from B is outside past their arrival deadline. B’s record is returned.
- **Remediation:** Parenthesize the entire late-return condition before adding authorization:

```sql
WHERE (
  (o.std_status = 'Out' AND o.arrival_datetime < NOW())
  OR
  (o.outpass_type = 'Local'
   AND vl.actual_arrival IS NOT NULL
   AND vl.actual_arrival::time > '20:00:00'::time)
)
AND s.hostel_id = $1
```

Also replace the fixed `20:00` comparison with the approved deadline or configured hostel policy, using the intended timezone.

---

**F07 — [ACCEPTED POLICY] Attendants can approve Home and Outstation passes**

- **Decision (2026-10-19):** Attendants are allowed to approve these passes. No approval-type restriction is required for F07. The original audit analysis below is retained as historical context only.

- **Component / File:** [dashboard.js:L377–431, L548–618](hostel-backend/authority/dashboard.js#L377).
- **Category:** Security.
- **Vulnerability / Flaw Analysis:** The documented workflow reserves Home/Outstation approval for wardens. Single and bulk approval check hostel and pending status but never `outpass_type`.
- **Proof of Concept / Failure Scenario:** An attendant approves a Home pass in their hostel. The isolated handler reproduction confirms acceptance.
- **Remediation:** Enforce the type policy in both selection and mutation predicates:

```sql
AND ($3::boolean OR o.outpass_type = 'Local')
```

Here `$3` means the authenticated actor currently has warden/chief-warden authority. Apply the same rule to rejection and pending queues. Do not rely on frontend filtering.

---

**F08 — [HIGH] Authority removal and approval revocation do not revoke access**

- **Component / File:** [authority.js:L66–89, L167–185, L405–416](hostel-backend/authority/authority.js#L66); [dashboard.js:L19–43](hostel-backend/authority/dashboard.js#L19); [refresh.js:L54–85](hostel-backend/auth/refresh.js#L54).
- **Category:** Security.
- **Vulnerability / Flaw Analysis:** Management changes do not invalidate sessions. Authorization trusts JWT roles. Hostel resolution can fall back to stale JWT claims after the authority row is deleted. Refresh can issue another token even when its authority query returns no row.
- **Proof of Concept / Failure Scenario:** Disable an already logged-in warden. Their existing token continues authorizing operations; their session can still refresh.
- **Remediation:** In one database transaction, change the authority state and revoke all actor sessions. Require an existing, approved authority on protected requests and refresh. Remove JWT hostel fallbacks for deleted or unauthorized actors. Invalidate cached sessions after commit, with versioning or authoritative checks to prevent stale-cache reauthorization.

---

**F09 — [HIGH] Refresh races can resurrect revoked sessions**

- **Component / File:** [refresh.js:L27–85](hostel-backend/auth/refresh.js#L27); [sessionService.js:L115–129, L162–181](hostel-backend/utils/sessionService.js#L115).
- **Category:** Correctness.
- **Vulnerability / Flaw Analysis:** Refresh verifies a previously read session and later unconditionally sets `is_active=true`. Logout between those operations is overwritten. Concurrent refreshes can both accept one old token and return different replacements. Cache deletion before the database update also permits stale repopulation.
- **Proof of Concept / Failure Scenario:** Pause refresh after token comparison, log out, then resume refresh. The update reactivates the session. The isolated update reproduction confirms this capability.
- **Remediation:** Rotate using an atomic compare-and-swap against the observed hash:

```sql
UPDATE user_session
SET refresh_token_hash = $1,
    refresh_expires_at = $2
WHERE id = $3
  AND is_active = true
  AND refresh_token_hash = $4
  AND refresh_expires_at > NOW()
RETURNING *;
```

Require one returned row before issuing tokens. Never reactivate sessions during refresh. Use a session version or authoritative revocation lookup to close cache races.

---

**F10 — [HIGH] Expired access tokens act as refresh credentials**

- **Component / File:** [sessionService.js:L215–246](hostel-backend/utils/sessionService.js#L215); [login.js:L244–258](hostel-backend/auth/login.js#L244); [login-authority.js:L157–172](hostel-backend/auth/login-authority.js#L157).
- **Category:** Security.
- **Vulnerability / Flaw Analysis:** `/me` accepts an expired, previously valid access token when its session remains active and reissues an access cookie without proving possession of the refresh token.
- **Proof of Concept / Failure Scenario:** A stolen access token remains usable to obtain renewed authentication through `/me` after its nominal 15-minute expiration, until the session’s refresh window ends.
- **Remediation:** Make `/me` require an unexpired access token. Permit renewal only through `/refresh` with refresh-token validation and atomic rotation. This also requires the client fix in F28.

---

**F11 — [HIGH] Guard authorization does not enforce terminal type or consistent hostel scope**

- **Component / File:** [guard.js:L11–15](hostel-backend/guard/guard.js#L11); [hostelGuard.js:L9–10, L172–175, L348–379](hostel-backend/guard/hostelGuard.js#L9).
- **Category:** Security.
- **Vulnerability / Flaw Analysis:** Device authentication does not enforce `guard_type`. Hostel devices can call main-gate endpoints. Hostel offline replay fetches `student_hostel_id` but never compares it with the device’s hostel. The online ownership check skips enforcement when either ID is absent.
- **Proof of Concept / Failure Scenario:** A hostel terminal requests the campus-wide monitor or submits a main-gate action. After F12’s SQL issue is fixed, a hostel replay can also mutate another hostel’s pass.
- **Remediation:** Put explicit role middleware on each router:

```js
function requireGuardType(type) {
  return (req, res, next) => {
    if (req.guardDevice.guard_type !== type) {
      return next(new ApiError(403, "Wrong terminal type"));
    }
    next();
  };
}
```

For hostel mutations, require non-null matching hostel IDs and enforce that predicate in the locking SQL. Mount authentication once; currently hostel requests traverse verification in both routers.

---

**F12 — [HIGH] Hostel offline sync fails against the supplied schema**

- **Component / File:** [hostelGuard.js:L317–323](hostel-backend/guard/hostelGuard.js#L317); [db.sql:L234–242](hostel-backend/db/db.sql#L234).
- **Category:** Feature Defect.
- **Vulnerability / Flaw Analysis:** `hostel_guard_action_log.id` is `TEXT`, but replay deduplication compares it with `ANY($1::uuid[])`. PostgreSQL cannot resolve `text = uuid`. The query runs before per-record error handling.
- **Proof of Concept / Failure Scenario:** Submit a nonempty hostel log batch against a database created from `db.sql`; the prefetch query fails and no logs are processed.
- **Remediation:** Match the declared column type:

```sql
SELECT id
FROM hostel_guard_action_log
WHERE id = ANY($1::text[]);
```

Alternatively migrate IDs consistently to UUID, including existing data and every dependent query. This is a schema-level finding, not a live-database reproduction.

---

**F13 — [HIGH] Completed and expired outpasses can authorize new exits**

- **Component / File:** [guard.js:L134–153, L268–293, L463–491](hostel-backend/guard/guard.js#L134); [hostelGuard.js:L177–200](hostel-backend/guard/hostelGuard.js#L177); [students.js:L739–748](hostel-backend/authority/students.js#L739).
- **Category:** Correctness.
- **Vulnerability / Flaw Analysis:** Exit paths check approval and movement state but omit active status and validity windows. Completed passes retain `outp_status='Approved'`, making them reusable. Main-gate paths also do not require the prerequisite hostel exit.
- **Proof of Concept / Failure Scenario:** Complete a trip, then submit another `/record-entry` exit using the same ID. Confirmed by an isolated handler reproduction.
- **Remediation:** Implement one transaction-level transition service used by online, bulk, and offline endpoints. For campus exit require:

```js
if (
  pass.outp_status !== "Approved" ||
  !pass.is_active ||
  pass.std_status !== "In" ||
  pass.hostel_std_status !== "Out"
) {
  throw new ApiError(409, "Invalid campus-exit transition");
}
```

Validate the departure/expiration policy before exit. Preserve a separate return/reconciliation path for overdue students; expiration must not prevent recording their safe return.

---

**F14 — [HIGH] Campus return removes the pass before mandatory hostel return**

- **Component / File:** [guard.js:L191–195, L507–512](hostel-backend/guard/guard.js#L191); [hostelGuard.js:L94–95](hostel-backend/guard/hostelGuard.js#L94); [queries.js:L188–201](hostel-guard/src/guard/db/queries.js#L188).
- **Category:** Feature Defect.
- **Vulnerability / Flaw Analysis:** Campus return sets `is_active=false` while hostel status remains `Out`. Hostel sync removes every inactive record, so the required final hostel check-in disappears from the normal terminal workflow.
- **Proof of Concept / Failure Scenario:** Record hostel exit, campus exit, campus return, then sync the hostel terminal before hostel arrival. The pass is removed.
- **Remediation:** Separate “exit permission consumed” from “journey completed.” Campus return must consume further campus-exit permission while retaining a pending hostel-return record. Mark the journey completed only after both return states are satisfied. Update API filters, local cache filters, cancellation, and new-pass eligibility together.

---

**F15 — [HIGH] Automatic scanner endpoint contains an invalid locking query**

- **Component / File:** [guard.js:L245–258](hostel-backend/guard/guard.js#L245).
- **Category:** Correctness.
- **Vulnerability / Flaw Analysis:** The query uses `LEFT JOIN room r` followed by unqualified `FOR UPDATE`, attempting to lock the nullable join side. PostgreSQL rejects this form.
- **Proof of Concept / Failure Scenario:** Call `/api/guard/scan` with an authenticated device and a pass ID. Query processing fails before normal transition validation.
- **Remediation:** Restrict the lock to the outpass relation:

```sql
WHERE o.id = $1
FOR UPDATE OF o;
```

If student-level serialization is required, acquire that lock explicitly in a consistent order. PostgreSQL documents relation-specific locking with `FOR UPDATE OF ...`: [SELECT locking clauses](https://www.postgresql.org/docs/18/sql-select.html).

---

**F16 — [HIGH] Delta-sync cursors can permanently skip committed changes**

- **Component / File:** [guard.js:L56–68](hostel-backend/guard/guard.js#L56); [hostelGuard.js:L76–87](hostel-backend/guard/hostelGuard.js#L76); [syncEngine.js:L47–69](hostel-guard/src/guard/sync/syncEngine.js#L47).
- **Category:** Correctness.
- **Vulnerability / Flaw Analysis:** The response cursor is application time captured after the query. A transaction can commit after the query snapshot but before that cursor. Its earlier `updated_at` then falls below the next request’s cutoff. Transaction-start timestamps make long-running writes especially vulnerable.
- **Proof of Concept / Failure Scenario:** Hold an approval transaction open, execute a monitor query, commit the approval, then return the monitor response. The next delta may never include the approval.
- **Remediation:** Use a durable change feed whose cursor represents committed, published changes. A concrete design is a transactional outbox plus a serialized publisher that assigns delivery sequence numbers after source commits. Page by that published sequence and retain tombstones. Do not replace this with a bare sequence allocated inside concurrent source transactions; that still permits commit-order gaps.

---

**F17 — [HIGH] Offline idempotency is checked before the transaction and recorded after mutations**

- **Component / File:** [guard.js:L430–454, L478–534](hostel-backend/guard/guard.js#L430); [hostelGuard.js:L316–340, L411–417](hostel-backend/guard/hostelGuard.js#L316).
- **Category:** Correctness.
- **Vulnerability / Flaw Analysis:** Duplicate IDs are prefetched before processing. State mutations happen before `ON CONFLICT DO NOTHING`, and the conflict result is ignored. A duplicate event can therefore mutate state again even though its audit insertion is discarded.
- **Proof of Concept / Failure Scenario:** A stale batch contains exit E. Another replay processes E and the subsequent return. The stale batch then replays E against `In`, reopening the trip.
- **Remediation:** Claim the event ID at the start of the same transaction:

```sql
INSERT INTO guard_action_log
  (id, outpass_id, action, gate, remark, guard_id, actioned_at)
VALUES ($1,$2,$3,$4,$5,$6,$7)
ON CONFLICT (id) DO NOTHING
RETURNING id;
```

If no row is returned, verify that the stored event belongs to the same device and payload, then acknowledge without mutations. Otherwise lock and validate the transition; rollback also removes the claim on failure.

---

**F18 — [HIGH] Replays silently discard out-of-order physical movements**

- **Component / File:** [guard.js:L497–520](hostel-backend/guard/guard.js#L497); [hostelGuard.js:L366–421](hostel-backend/guard/hostelGuard.js#L366).
- **Category:** Correctness.
- **Vulnerability / Flaw Analysis:** An entry received while the server says `In` is acknowledged as already processed, although it may be a distinct event whose exit has not arrived. Sorting within one batch cannot order events across terminals or batches.
- **Proof of Concept / Failure Scenario:** Terminal B syncs a return before offline terminal A syncs its exit. The return is acknowledged without a transition; A’s later exit leaves the student falsely outside.
- **Remediation:** Distinguish duplicate event IDs from state conflicts. Preserve conflicting events for reconciliation, return structured conflict reasons, and use expected aggregate versions/predecessor identifiers. For disconnected terminals, retain the event history and explicitly resolve incompatible ordering; current-state equality is not evidence of prior processing.

---

**F19 — [HIGH] Browser crashes strand queued actions in `SYNCING`**

- **Component / File:** [syncEngine.js:L93–107, L158–174](hostel-guard/src/guard/sync/syncEngine.js#L93); [queries.js:L121–125, L152–156, L237–240](hostel-guard/src/guard/db/queries.js#L121).
- **Category:** Correctness.
- **Vulnerability / Flaw Analysis:** Pending queries exclude `SYNCING`. A crash after marking records but before acknowledgment prevents future retries. The “queue empty” check also excludes them, allowing server pulls to overwrite local state despite unresolved events.
- **Proof of Concept / Failure Scenario:** Close the tab immediately after `markLogsSyncing()`, then reopen.
- **Remediation:** Add an owner and expiring lease to each claimed batch. Recover expired `SYNCING` leases at startup. Count every unresolved state when deciding whether local overlays are pending. Acquire a cross-tab sync lock before reading the queue and keep it through push, acknowledgment, and reconciliation.

---

**F20 — [HIGH] Offline batch sizing and permanent failures can stop all synchronization**

- **Component / File:** [index.js:L82–83](hostel-backend/index.js#L82); [syncEngine.js:L99–138, L164–174](hostel-guard/src/guard/sync/syncEngine.js#L99); [hostelSyncEngine.js:L80–106, L117–124](hostel-guard/src/guard/sync/hostelSyncEngine.js#L80).
- **Category:** Feature Defect.
- **Vulnerability / Flaw Analysis:** Clients send 500 full local records, including display metadata, against a 100 KiB server body limit. A representative batch exceeds that limit in the reproduction. Rejected records are retried forever, and any remaining failed record prevents all pulls.
- **Proof of Concept / Failure Scenario:** Accumulate 500 movements offline. Reconnect: the request receives 413, records become `FAILED`, and the same oversized batch repeats indefinitely.
- **Remediation:** Send only event fields and partition by UTF-8 byte size, with headroom below 100 KiB. Distinguish retryable failures from permanent rejection. Move permanent failures to a visible reconciliation queue and continue receiving server updates with per-record local overlays. Add request deadlines so hung fetches cannot retain `_isFlushing` indefinitely.

---

**F21 — [HIGH] “Clear History” deletes unsynchronized movement evidence**

- **Component / File:** [queries.js:L173–175, L269–270](hostel-guard/src/guard/db/queries.js#L173); [GateLogs.jsx:L57](hostel-guard/src/guard/GateLogs.jsx#L57); [HostelLogs.jsx:L41](hostel-guard/src/guard/HostelLogs.jsx#L41).
- **Category:** Correctness.
- **Vulnerability / Flaw Analysis:** Both history-clearing helpers clear the entire queue table, including pending, failed, and syncing events.
- **Proof of Concept / Failure Scenario:** Record an exit offline and clear history before reconnecting. The server never receives the movement.
- **Remediation:** Clear acknowledged history only:

```js
export async function clearAllActionLogs() {
  await guardDb.action_logs
    .where("sync_status")
    .equals("SYNCED")
    .delete();
}

export async function clearAllHostelActionLogs() {
  await guardDb.hostel_action_logs
    .where("sync_status")
    .equals("SYNCED")
    .delete();
}
```

Display the number of unresolved events separately and protect them from ordinary history cleanup.

---

**F22 — [HIGH] Device revocation, reset, and hardware binding are not enforced consistently**

- **Component / File:** [guardDeviceAuth.js:L26–43, L73–86](hostel-backend/middleware/guardDeviceAuth.js#L26); [authority.js:L301–311, L346–352](hostel-backend/authority/authority.js#L301); [deviceAuth.js:L71–96](hostel-backend/guard/deviceAuth.js#L71).
- **Category:** Security.
- **Vulnerability / Flaw Analysis:** Device credentials are cached for 120 seconds but management operations do not invalidate them. A missing fingerprint is accepted, and a changed fingerprint is automatically stored. Activation uses a separate read and update, permitting competing activation attempts to overwrite credentials.
- **Proof of Concept / Failure Scenario:** Warm a device cache, revoke the device, and continue calling protected endpoints. Alternatively, copy a device ID/token to another client and omit its fingerprint.
- **Remediation:** Atomically consume activation codes and transition only from `PENDING_ACTIVATION`; add expiration and clear the code on success. Enforce revocation using authoritative state or versioned credentials. Invalidate caches after management changes. If physical device binding is required, use a non-exportable device key and challenge signatures; a supplied fingerprint is not proof of hardware possession.

---

**F23 — [HIGH] Date validation and database persistence disagree about timezones**

- **Component / File:** [outpass.js:L204–223, L284–294](hostel-backend/outpass/outpass.js#L204); [db.sql:L115–123, L202–210](hostel-backend/db/db.sql#L115).
- **Category:** Correctness.
- **Vulnerability / Flaw Analysis:** JavaScript validates an instant with its offset, then persists the original string into `TIMESTAMP WITHOUT TIME ZONE`. PostgreSQL ignores the offset for that column type. Equivalent instants can therefore be stored differently. [PostgreSQL date/time behavior](https://www.postgresql.org/docs/current/datatype-datetime.html).
- **Proof of Concept / Failure Scenario:** Submit equivalent departures as `12:00Z` and `17:30+05:30`; validation treats them identically, while timestamp storage preserves different wall times.
- **Remediation:** Require offset-bearing ISO inputs, normalize once, and store event/deadline instants as `TIMESTAMPTZ`:

```js
const departureValue = departure?.toISOString() ?? null;
const arrivalValue = arrival?.toISOString() ?? null;
```

Migrate existing columns only after determining which timezone existing values represent. Do not apply a blanket UTC conversion to mixed historical data.

---

**F24 — [HIGH] Student registration can fabricate hostel inventory and bypass allocation constraints**

- **Component / File:** [sigup.js:L196–215](hostel-backend/auth/sigup.js#L196); [hostel.js:L12–43](hostel-backend/db/hostel.js#L12); [db.sql:L20–28](hostel-backend/db/db.sql#L20).
- **Category:** Correctness.
- **Vulnerability / Flaw Analysis:** Public signup creates arbitrary hostels and rooms. It does not reserve capacity or update occupancy. Room creation performs check-then-insert; the nullable `block` in the uniqueness key also permits duplicate null-block rooms.
- **Proof of Concept / Failure Scenario:** Register using a nonexistent hostel/room, or register multiple students into a full room. Concurrent requests can create duplicate room rows.
- **Remediation:** Signup must select existing authorized inventory or leave allocation pending. For allocation, lock the room and reserve capacity atomically:

```sql
UPDATE room
SET current_occupancy = current_occupancy + 1
WHERE id = $1
  AND hostel_id = $2
  AND current_occupancy < max_capacity
RETURNING id;
```

Require one row and insert the student in the same transaction. Add uniqueness that treats null blocks consistently, after cleaning duplicates. Populate verified academic-year data; currently signup leaves `current_year` null while outpass creation defaults unknown students to non-first-year.

---

**F25 — [HIGH] OTP delivery failures are reported as successful jobs**

- **Component / File:** [otp.js:L24–25, L38–50](hostel-backend/auth/otp.js#L24); [emailQueue.js:L53–57, L87–116](hostel-backend/queues/emailQueue.js#L53); [sigup.js:L54–65](hostel-backend/auth/sigup.js#L54).
- **Category:** Feature Defect.
- **Vulnerability / Flaw Analysis:** Mailgun failures are swallowed, so BullMQ considers the job successful and never retries. Production email addresses containing `stress_` or `bench_` silently skip delivery. OTPs are queued before their database insertion. The Redis fallback is non-durable and has no concurrency bound.
- **Proof of Concept / Failure Scenario:** Mailgun returns an error: the API still reports success and the job completes. A database insert failure after enqueue can deliver an OTP that cannot be verified.
- **Remediation:** Throw delivery errors, remove recipient-name test bypasses, and configure a bounded external request timeout. Persist OTP and an email-outbox row in one transaction. Dispatch after commit with expiry checks, capped concurrency, retries, and visible terminal failure. When durable queuing is unavailable, fail explicitly or use a bounded durable fallback.

---

**F26 — [HIGH] Rate limiting is bypassable and does not scale across workers**

- **Component / File:** [rateLimiter.js:L3–12, L44–49](hostel-backend/middleware/rateLimiter.js#L3); [deviceAuth.js:L17–21](hostel-backend/guard/deviceAuth.js#L17); [cluster.js:L14–22](hostel-backend/cluster.js#L14).
- **Category:** Security.
- **Vulnerability / Flaw Analysis:** Limiters use process-local storage and attacker-supplied identities. Device activation actually authenticates `phone`, but its shared limiter prefers `email` and `rollno` if supplied. An attacker can vary an irrelevant email while attacking one phone. Adding workers multiplies per-identity allowances.
- **Proof of Concept / Failure Scenario:** Repeatedly call device activation with a fixed phone and a different extra email each time; each request receives a separate limiter key.
- **Remediation:** Use shared atomic Redis counters and endpoint-specific keys derived from the actual credential being checked. Layer normalized per-account, per-IP/network, and global admission budgets. Apply per-device limits to scan/sync/verification and per-student limits to creation. Configure proxy trust for the actual deployment topology.

---

**F27 — [MEDIUM] Unbounded retrieval and synchronous logging undermine concurrency**

- **Component / File:** [guard.js:L56–78, L564–568](hostel-backend/guard/guard.js#L56); [outpass.js:L353–380](hostel-backend/outpass/outpass.js#L353); [dashboard.js:L270–300](hostel-backend/authority/dashboard.js#L270); [queries.js:L71–81, L165–167](hostel-guard/src/guard/db/queries.js#L71); [logger.js:L23–44](hostel-backend/utils/logger.js#L23).
- **Category:** Scalability / Performance.
- **Vulnerability / Flaw Analysis:** Guard snapshots/deltas, student history, and day-scholar lists are unbounded. Monitor limits are not capped. Several responses serialize the same rows under both `data` and `outpasses`. Local lookup loads all records despite existing indexes. Every HTTP completion performs synchronous filesystem operations; rotated logs have no retention bound.
- **Proof of Concept / Failure Scenario:** Grow historical records and reconnect many terminals simultaneously. Each request materializes and serializes large result sets while synchronous log writes block its worker. Exact saturation thresholds require measurement.
- **Remediation:** Page snapshots/change feeds, cap monitor limits, return one canonical array, and paginate histories. Replace local full-table lookups with indexed queries:

```js
const byId = await guardDb.outpasses.get(clean);
if (byId) return byId;

return guardDb.outpasses
  .where("roll_no")
  .equalsIgnoreCase(clean)
  .first();
```

Use asynchronous structured logging with external retention. Bound sync work per request rather than holding one database connection through hundreds of sequential transactions. Add indexes based on measured query plans; existing “scale” indexes do not prove adequate capacity.

---

**F28 — [MEDIUM] Clients discard valid sessions instead of refreshing them**

- **Component / File:** [api.js:L51–73](hostel-frontend/src/utils/api.js#L51); [authority api.js:L28–41](hostel-authority/src/utils/api.js#L28); [AdminLayout.tsx:L13–17](hostel-authority/src/attendant/AdminLayout.tsx#L13).
- **Category:** Feature Defect.
- **Vulnerability / Flaw Analysis:** Protected request 401s clear storage and redirect without attempting refresh. `/me` only supplies incidental renewal on application initialization. Logout starts a request and navigates immediately, potentially aborting server-side revocation.
- **Proof of Concept / Failure Scenario:** Leave a dashboard open beyond access-token expiration and perform an action: the user is sent to login despite a valid refresh session. Under a slow connection, logout navigation can occur before revocation completes.
- **Remediation:** Implement a shared single-flight refresh operation, retry the original request once, and redirect only when refresh fails. Retain the required session identifier. Await logout completion before clearing authentication state and navigating; surface failure rather than silently treating it as server logout.

---

**F29 — [HIGH] Database TLS verification is disabled and failure logs retain credentials**

- **Component / File:** [db.js:L22–24, L41–47](hostel-backend/db/db.js#L22); [logger.js:L113–130](hostel-backend/utils/logger.js#L113).
- **Category:** Security.
- **Vulnerability / Flaw Analysis:** Cloud database connections explicitly disable certificate verification. Query failure logging includes every parameter, which can contain device tokens, activation codes, refresh hashes, OTP hashes, and personal data.
- **Proof of Concept / Failure Scenario:** A network intermediary presents an untrusted certificate and is not rejected by this setting. A failing credential-bearing SQL statement writes its parameters to multiple log files.
- **Remediation:** Enable certificate verification with the provider’s trusted CA configuration:

```js
ssl: isCloudDb ? { rejectUnauthorized: true } : false
```

Supply an explicit trusted CA where required. Log query identifiers, SQLSTATE, timing, and correlation IDs; redact or omit parameter values for authentication and personal-data queries. Audit and rotate credentials exposed in retained logs where exposure is established.

---

**F30 — [MEDIUM] Expiration and cleanup lifecycles are incomplete**

- **Component / File:** [outpass.js:L147–168](hostel-backend/outpass/outpass.js#L147); [index.js:L222–234](hostel-backend/index.js#L222); [cluster.js:L45–50](hostel-backend/cluster.js#L45).
- **Category:** Feature Defect.
- **Vulnerability / Flaw Analysis:** Unused pending/approved passes do not automatically expire and continue blocking same-category applications. The only scheduled cleanup is OTP deletion, and it starts only when `index.js` is the main module. The supplied `cluster.js` imports it, so that cleanup is absent in that launch mode.
- **Proof of Concept / Failure Scenario:** Leave an unused approved Local pass active overnight. A subsequent Local application is rejected as a duplicate. Run the Docker entry point: the OTP cleanup interval is not installed.
- **Remediation:** Add a dedicated scheduler/worker that expires unused passes in bounded, locked batches and emits sync tombstones. Preserve overdue trips with outstanding returns. Schedule OTP/session retention independently of the HTTP entry point, with one elected worker or idempotent jobs.

---

**F31 — [MEDIUM] Day-scholar registration lacks a distinct eligibility boundary**

- **Component / File:** [guard.js:L593–607, L615–646](hostel-backend/guard/guard.js#L593); [db.sql:L162–179](hostel-backend/db/db.sql#L162).
- **Category:** Security.
- **Vulnerability / Flaw Analysis:** Registration only requires an existing student roll number. It does not verify a day-scholar designation, and the schema does not make day-scholar roll numbers unique. Movement logging then bypasses the outpass lifecycle entirely.
- **Proof of Concept / Failure Scenario:** A guard registers an ordinary hostel resident as a day scholar and logs movements through that path; repeated registration can create duplicate identities.
- **Remediation:** Establish an authority-controlled residency classification and reference a unique student ID from the day-scholar record. Require that classification when registering and logging movements. Add a uniqueness constraint after deduplication. If unrestricted guard conversion is intentional, it needs an explicit audited override policy rather than implicit eligibility.

### 3. Immediate Action Plan & Prioritized Backlog

1. **Close authentication and cross-origin vulnerabilities.**
   - Fix F01–F03 and F09–F10.
   - Require verified logout identities.
   - Make refresh rotation atomic and stop expired access tokens from renewing themselves.

2. **Enforce one authorization policy across every mutation path.**
   - Fix F04–F06 and F08. F07 is accepted behavior; F11 is deferred.
   - Derive hostel scope from current database assignments.
   - Revoke sessions when staff authority changes.

3. **Restore executable gate workflows.**
   - Fix the hostel ID comparison and scanner locking query: F12 and F15.
   - Verify these against an isolated database built from the supplied schema.

4. **Unify movement state transitions.**
   - Fix F13. F14 is deferred.
   - Model consumed exit permission separately from pending return obligations.
   - Use the same transition service for online, bulk, and offline actions.

5. **Make offline replay durable and reconcilable.**
   - Fix F16–F19 and F21. F20 is deferred.
   - Claim event IDs transactionally.
   - Preserve out-of-order conflicts.
   - Recover abandoned leases, enforce byte-based batches, and protect unresolved history.

6. **Repair device and account lifecycle enforcement.**
   - Fix F22, F24, F28, and F31.
   - Make activation atomic, enforce terminal type, validate inventory, and complete refresh/logout flows.

7. **Normalize time and expiration semantics.**
   - Fix F23 and F30.
   - Determine historical timestamp meaning before migration.
   - Add explicit expiration and overdue-return handling.

8. **Harden external dependencies and admission control.**
   - Fix F25–F26 and F29.
   - Use durable email delivery, distributed endpoint-specific limits, verified database TLS, and redacted logs.

9. **Establish measurable capacity limits.**
   - Fix F27.
   - Benchmark bounded snapshots, replay batches, approval contention, Redis failure, and database-pool saturation.
   - Record p95/p99 latency, event-loop delay, pool wait time, queue age, payload size, and reconciliation backlog.

10. **Gate release on adversarial workflow tests.**
    - Include cross-hostel access, revoked actors, simultaneous refresh/logout, duplicate and reordered events, crash recovery, expired passes, and the complete four-checkpoint journey.
    - Keep the six audit reproductions as evidence, then convert them into regression tests that assert the corrected behavior.
