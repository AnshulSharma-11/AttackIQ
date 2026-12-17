# Nexavise Sentinel (MVP), Java / Spring Boot edition

Authorised attack-surface discovery, vulnerability assessment, transparent risk scoring and attack-path
intelligence. Built for the 7-day Nexavise Consulting assignment. It answers one question:
**what do we have, what is vulnerable, what matters most, and how could weaknesses connect?**

```
Authorised asset -> Discovery -> Scan job (Redis queue) -> Scanner worker (nmap / nuclei)
   -> Parser + sanitiser -> Normalised, de-duplicated finding -> Risk engine -> Attack graph -> Dashboard / Report
```

> **Read this first: verification status.** This Java backend was written in an environment where Maven Central is
> unreachable, so it has **not been built with real Spring/Hibernate**. What was verified: (1) all 101 classes type-check with
> `javac` against API stubs for every Spring/JPA/Jackson/JJWT type used (a deliberately injected error was caught, so the check is
> real); (2) the pure-logic parts were *executed*: target validation, nmap XML parsing incl. XXE rejection, exposed-service
> rules, nuclei normalisation, sanitising. **Not verified:** Spring wiring, JPA mappings, derived queries, JSON binding, the
> Docker build. The included `FlowTest` exercises exactly those; run `mvn verify` first and expect to fix small issues.
> The same design was fully run and tested in the Python edition (all 9 end-to-end tests passing, real nmap run).

## Quick start (Docker Compose)

```bash
cp .env.example .env     # set SENTINEL_SECRET_KEY (32+ chars) and POSTGRES_PASSWORD; set SENTINEL_SEED_DEMO=true for demo data
docker compose up --build -d
docker compose logs api | grep -A4 "Demo data created"     # demo logins (password generated once, or SENTINEL_DEMO_PASSWORD)
```

UI: **http://localhost:8080**, API + OpenAPI/Swagger: **http://localhost:8000/docs**.
Demo targets are simulated (`*.lab.sentinel.local`), so nothing real is scanned. For real nmap + nuclei against a
deliberately vulnerable local app: `docker compose --profile lab up -d lab-target`, add `lab-target` as an asset, approve it as admin, scan it.

## Local development without Docker

```bash
cd backend
export SENTINEL_SECRET_KEY=$(openssl rand -base64 48)
export SENTINEL_EAGER=true SENTINEL_SEED_DEMO=true     # jobs run inline (dev/tests only), H2 file DB, no Redis needed
mvn spring-boot:run                                    # API on :8000, demo credentials printed in the log
mvn verify                                             # 8 end-to-end tests (H2, simulated targets)
cd ../frontend && npm install && npm run dev           # http://localhost:5173 (proxies /api -> :8000)
```
Real mode: run Redis, start the API normally, and start a worker with
`java -jar target/sentinel-1.0.0.jar --spring.profiles.active=worker` on a host that has `nmap` and `nuclei`.

## Demo walkthrough (5 to 10 minutes)

1. **Sign in** as admin; choose the project. Sign in as the analyst in a private window to show role differences.
2. **Attack surface**: add `new.acme.lab.sentinel.local` as the analyst: it stays *waiting for an administrator*. Try to scan it: the API refuses (403). Approve it as admin.
3. **Scan center**: run *Discovery*, then *Start scan* with nmap + nuclei; watch job progress; try cancel.
4. **Vulnerabilities**: open a finding: evidence, remediation, history and **"Why this score"**. Mark it false positive and watch score and paths change. Assign it.
5. **Dashboard**: project risk, trend, most dangerous path, top assets and findings.
6. **Attack paths**: `portal` (Tomcat default login) -> `app01` (Jenkins default login) -> `db01` (exposed Redis). Hover edges; read "Why this is risky" and the score breakdown.
7. **Reports**: generate executive and technical reports; preview and download.
8. **Administration**: users/roles, audit log, integration status (worker heartbeat).

## Architecture

| Layer | Choice |
|---|---|
| Frontend | React 18 + TypeScript + Tailwind (Vite), served by nginx (unchanged from the Python edition: identical JSON API) |
| API | Java 21, Spring Boot 3.3 (web, data-jpa, data-redis), JWT (jjwt) access + refresh tokens, springdoc OpenAPI at `/docs` |
| Database | PostgreSQL (H2 for dev/tests); 21 JPA entities in `Models.java` |
| Queue / worker | Redis list queue. **Separate worker image target / Spring profile `worker`** (no web server) is the only place nmap and nuclei exist; heartbeat in Redis feeds the integrations page |
| Graph | Relational graph (assets = nodes, links + inferred /24 adjacency = edges) searched in Java |
| Scanners | Nmap (explicit port list incl. Redis; exposed-service rules), Nuclei (JSONL, non-destructive tags only), built-in discovery (DNS, TCP connect, HTTP probe) |

Code map (`backend/src/main/java/com/nexavise/sentinel`): `Controllers.java` (REST), `Core.java` (auth, errors, config, access/tenant checks),
`Normalizer.java` (parse, sanitise, dedupe), `Scanners.java` (adapters), `Jobs.java` (runner, queue, worker loop), `Risk.java` (scoring + attack paths),
`Views.java` (JSON shapes + HTML reports), `Models.java`/`Repos.java`, `Seed.java`. `lab.json` holds the simulated targets.

## Risk score (0 to 100, always explained)
Severity (max 35) + CVSS (10) + internet exposure (20) + asset criticality x4 (20) + known exploitability (10) + attack-path involvement (5).
False positive / resolved = 0; accepted risk = -60%. Every factor and reason is stored with the finding and shown in UI and reports.
Project risk = 0.7 x mean of top 5 finding scores + 0.3 x best attack-path score.

## Attack paths
A *foothold* is an active finding of severity medium or higher. From a foothold an attacker reaches adjacent assets (explicit relationship, or same /24).
Paths start at an internet-exposed foothold and end at a criticality 4 or 5 asset with a weakness (max 4 hops, best path per entry/target pair).
Path score = 0.6 x mean weakness risk + 6 x target criticality + 10 (internet entry) - 3 per extra hop. Recomputed after scans, status changes, criticality/exposure changes and relationship edits.

## Security controls (details in `docs/TECHNICAL_REPORT.md`)
* **Authorisation gate**: attestation required; analysts' assets stay *pending* until an admin approves; enforced at request time (403) **and again inside the worker**.
* **Isolation**: API target has no scanners; worker is a separate non-root container with `cap_drop: ALL`, read-only FS, memory/pid limits, own network; DB/Redis on an internal network.
* **Tenant isolation**: every route resolves the project via the caller's organisation (`Access.project`); cross-tenant returns 404.
* **RBAC**: Admin (users, approvals, accepted risk, audit log) vs Analyst (assets, scans of approved assets, triage).
* **Input/output safety**: allow-list target validation (blocks `-oN`), `ProcessBuilder` argument arrays (no shell), nuclei excludes `dos,fuzz,intrusive,bruteforce`, nmap XML parsed with DOCTYPE disabled, control chars stripped and lengths capped, React escapes output, reports `htmlEscape` everything and render in a sandboxed iframe.
* **Secrets**: only from environment; the app refuses to start without a 32+ char `SENTINEL_SECRET_KEY`; demo password generated at seed time.
* **Audit log** for logins (incl. failures), asset/scan/finding/report/user actions and worker events; bcrypt; DB-backed login throttle (5 failures / 15 min); JWT access/refresh type separation; security headers.

## Assumptions and limitations
* **Not built against real Spring in the authoring environment** (see top). Docker images and the Nuclei adapter are also unrun.
* The discovery HTTP probe trusts any TLS certificate and skips hostname verification (to fingerprint self-signed assets); it only ever contacts approved assets.
* Schema comes from Hibernate `ddl-auto=update` (MVP). Generate DDL for review with
  `-Dspring.jpa.properties.jakarta.persistence.schema-generation.scripts.action=create -Dspring.jpa.properties.jakarta.persistence.schema-generation.scripts.create-target=docs/schema.sql`. Flyway is the production follow-up.
* Multi-step operations (e.g. rebuilding attack paths) are not wrapped in a single DB transaction; fine for an MVP, not for concurrent heavy use.
* Graph search runs in Java over relational tables, not Neo4j. Asset relationships are entered by users plus inferred same-/24.
* Worker needs DB access to persist results (a compromised worker could read the DB); next step is posting results to the API with a scoped token.
* Tokens live in `sessionStorage` (httpOnly cookies + CSRF would be stronger); throttling is per account, not per IP.
* Roles are a column on `users` (admin | analyst), not a separate table. Nmap scans an explicit port list rather than its default top-1000 (which omits Redis).
