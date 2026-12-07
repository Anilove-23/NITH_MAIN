# Deployment Readiness and Load Assessment

Assessment date: 2026-10-19

## Verdict

Launch as a controlled pilot, not a full-campus rollout. The project's actual successful-request capacity has not been measured reliably. The current code does not support a defensible claim of 500 requests per second or 10,000 concurrent users.

This assessment is based on inspection of the backend, database pool configuration, guard polling, deployment configuration, and existing stress-test scripts. No production load test was performed for this assessment. Hosting CPU, RAM, instance count, database plan, and production data volume remain unconfirmed.

## Current Limits and Bottlenecks

| Area | Current configuration or behavior | Practical impact |
|---|---|---|
| Student login | 200 authentication requests per public IP per 15 minutes | Password login plus OTP verification requires at least two requests. This allows at most approximately 100 successful logins per 15 minutes on a shared campus public IP, assuming no other authentication traffic. Retries, refreshes, and other auth calls reduce that number. |
| Database pool | 5 connections per cluster worker by default; 50 for a non-worker process | Slow queries and transactions cause requests to queue. More workers also increase total database connection demand. |
| OTP delivery | A database transaction and connection stay open while waiting for email delivery, with a 10-second application timeout | A login rush or slow email provider can occupy connections needed by normal application traffic. |
| Guard polling | Each active sync engine polls every 30 seconds | 20 terminals running one engine each produce approximately 0.67 polling requests per second before scans, extra pages, and offline uploads. This is a traffic calculation, not a capacity measurement. |
| Deployment prerequisites | Required migrations have not been applied during this work; production rate limiting requires working Redis | Core routes can fail even at low traffic if prerequisites are missing. |
| Growing history | Some history retrieval and local guard-log loading remain unbounded | Larger historical datasets can increase query cost, response size, and browser memory use. |

The shared-IP authentication limiter added during remediation is too restrictive for a campus-wide login rush and needs adjustment before launch while retaining abuse protection.

## Why the Existing Stress Tests Do Not Prove Capacity

- `hostel-backend/tests/max-load-stress.js` counts every HTTP status below 500 as success, including 401, 404, and 429 responses. Rejected requests do not demonstrate successful application throughput.
- That script prints an allocation of eight backend workers, but starts one HTTP server without forking those backend workers.
- It converts request throughput into user counts using arbitrary multipliers and prints a 10,000–15,000+ student capacity claim without validating that workload.
- `hostel-backend/tests/stress-benchmark.js` also counts unauthorized monitor responses as successes and prints a passing conclusion without enforcing successful business-operation thresholds.
- These scripts do not establish the capacity of successful authenticated student requests, approvals, gate movements, or offline replay under a representative production workload.

## Tomorrow's Rollout Assessment

| Scenario | Assessment |
|---|---|
| Full-campus rollout or simultaneous holiday departure | Not validated for launch. |
| Small supervised pilot | A reasonable next step after deployment prerequisites and login throttling are resolved. Start with 25–50 participating students and a few terminals. This is a proposed rollout limit, not a measured safe capacity. |
| Thousands of registered accounts | Account count alone does not establish load capacity. Concurrent activity, request frequency, query cost, and historical data volume matter. |

## What Is Needed for a Defensible Capacity Number

1. Confirm backend CPU, RAM, instance count, startup command, worker count, and PostgreSQL connection limits and plan.
2. Apply and verify the required database migrations on the intended deployment environment. Resolve historical timestamp semantics before conversion. Configure and verify Redis.
3. Adjust the authentication limit for shared campus networks and address database connections held during email delivery.
4. Run a production-like staging test with realistic data volumes and valid student, authority, and guard credentials. Include logins, reads, outpass creation, approvals, gate movements, and offline replay.
5. Count successful business operations separately from rejected requests. Measure sustained throughput, p95/p99 latency, error rates, CPU, memory, database pool wait time, and database utilization as load increases.
6. Set an operating limit below the measured saturation point, with headroom for bursts and failures.

## Existing Verification and Its Limits

The frontend, authority, and guard production builds passed, and 15 backend security tests passed during remediation. These checks do not establish throughput, peak-hour reliability, or database-backed end-to-end correctness. Required migrations were not applied during that work.

No reliable maximum concurrent-user or successful-request-per-second figure is available yet.
