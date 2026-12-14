# Inbound HTTP Request Trigger Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** an automation can start from an HTTP(S) request to its own secret URL, verified by key, secret header or
HMAC, and act on a record it finds or creates from the request data.

**Architecture:** `ANY /api/v1/hooks/{key}` finds the company and automation by `sha256(key)` in
`platform.webhooks`, verifies, parses and stores the request as an `automation_jobs` row (`request jsonb`). The
existing worker runs it with no current record until a `find_record` / `create_record{current}` action sets one.
"Wait" mode inserts the job already claimed and runs it at once, awaiting up to 10 s.

**Tech Stack:** Rust 2024, Axum, SQLx 0.9 (offline cache), Redis; Next.js 16, React 19, Bun, vitest.

**Spec:** `docs/superpowers/specs/2026-12-14-inbound-webhook-trigger-design.md` (this repo). Code lives in
`/home/user/king_crm` (repo `c0st1nus/king_crm`), branch `claude/blissful-wright-haedqc`. Paths below are relative
to `king_crm/`.

## Global Constraints

- King CRM `AGENT.md` golden rules: server enforces, client mirrors; absent ≡ forbidden; no SQL built from request
  strings (`AssertSqlSafe` only in the DDL engine and tests); nothing domain-specific in code; no `unwrap`/panics in
  production paths; no secrets in repo, logs or images; Russian UI, English code and docs.
- sqlx offline cache: after changing queries run `/tmp/claude-0/s/101337287781/scratchpad/prep.sh` (it exports
  `DATABASE_URL=postgres://kc:kc@127.0.0.1:5432/kc_prepare` and runs `cargo sqlx prepare -- --all-targets` against
  `scripts/sqlx-db.sh`'s URL); commit `.sqlx` changes.
- Gates: `SQLX_OFFLINE=true cargo test`, `SQLX_OFFLINE=true cargo clippy --all-targets -- -D warnings`,
  `cargo fmt`; frontend `bun run lint && bun run typecheck && bun run test && bun run build && bun run size &&
  bun run check:api`.
- Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` and
  `Claude-Session: https://claude.ai/code/session_01WfyWSinSfB8YyiL49mpCSq`. No model names elsewhere.
- Limits (from spec): key 256 bit base64url; body ≤ 1 MiB; IP list ≤ 20 entries; per-minute 1..=600, default 60;
  HMAC time window ±300 s, replay memory 600 s; wait mode 10 s; stored request body in runs ≤ 64 KiB.
- Uniform `404 not_found` for unknown key, disabled automation, non-webhook trigger, wrong method, inactive company.

## Review Focus

1. A request for company A's key never touches company B (state bound from the `platform.webhooks` row only) —
   test: two companies, A's key cannot create in B; B's automation id with A's key path → 404.
2. Secret material never stored or echoed: run log, `automation_runs.request`, wait-mode response and rejection
   stats contain no `authorization`, `cookie`, signature, timestamp or configured secret header — test asserts on
   the stored run request.
3. Replay and stale time for HMAC (`kc` format): same signed request twice → second 401; timestamp 301 s old →
   401 — tests.
4. Malformed input: invalid JSON with `application/json` → 400; non-UTF-8 text → 415; 1 MiB + 1 → 413; GET with a
   body is accepted and the body ignored — tests.
5. Automations with other triggers cannot use request data, and webhook automations cannot act on a record before
   having one (`no_request` / `needs_record`) — unit tests in validate.

---

### Task 1: Model, evaluation and validation (pure core)

**Files:** Modify `backend/src/core/automation/{model.rs, eval.rs, validate.rs}`; tests inline (`#[cfg(test)]`).

**Interfaces — Produces:**
- `Trigger::Webhook(Webhook)` serialized `{"type":"webhook", "method": "POST", "check": {...}, "ips": [..],
  "perMinute": 60, "respond": "accepted"|"result"}`.
  `pub struct Webhook { pub method: HttpMethod, pub check: WebhookCheck, #[serde(default)] pub ips: Vec<String>,
  #[serde(default = "sixty", rename = "perMinute")] pub per_minute: u32, #[serde(default)] pub respond: Respond }`.
  `pub enum WebhookCheck` tagged `type`, snake_case: `Key`, `Header { header: String, secret: String }`,
  `Hmac { secret: String, #[serde(default)] format: HmacFormat }`; `pub enum HmacFormat { Kc (default), Github }`
  (`"kc"`, `"github"`); `pub enum Respond { Accepted (default), Result }` (`"accepted"`, `"result"`).
  `event_kind()` → `None` for Webhook. `HttpMethod` gains nothing; allowed for webhook: GET, POST, PUT, PATCH.
- `Condition::Request { request: String, op: String, #[serde(default)] value: Json }` (untagged variant after
  `Compare`).
- `Source::Request(String)` → `{"field": …, "request": "body.price"}`.
- `Action::FindRecord { field: FieldId, value: String, #[serde(default)] missing: Missing }`,
  `pub enum Missing { Stop (default), Fail }` (`"stop"`, `"fail"`); `Action::kind()` → `"find_record"`.
- `Action::CreateRecord` gains `#[serde(default, skip_serializing_if = "is_false")] current: bool`.
- `Placeholder::Request(String)` for `{{request.<path>}}` (path non-empty, segments `[A-Za-z0-9_-]+`, ≤ 10 segments,
  first segment one of `body query header method ip`).
- `pub fn request_value<'a>(request: &'a Json, path: &str) -> Option<&'a Json>` (eval.rs): `header.X` matches
  lower-cased; numeric segment indexes arrays.
- `pub fn request_text(v: Option<&Json>) -> String` (string as is, number/bool to text, object/array JSON, none "").
- `pub fn evaluate_request(cond: &Condition, request: &Json) -> Result<bool, EvalError>` — All/Any/Not recurse;
  `Request` compares; `Compare` → `EvalError` (not allowed here).
- validate: new codes `no_request`, `needs_record`, `bad_method`, `bad_ip`, `bad_rate`, `bad_header`,
  `bad_secret_name`, `bad_path`.

- [x] **Step 1: failing tests** in `model.rs`/`eval.rs`/`validate.rs` test modules:
  - `webhook_trigger_round_trips` — the JSON above (with `check: {"type":"hmac","secret":"SITE"}`) parses, defaults
    `perMinute` 60, `respond` accepted, `format` kc, serializes back equal.
  - `request_paths_and_text` — `request_value(&json!({"body":{"a":[{"b":5}]},"header":{"x-d":"1"}}), "body.a.0.b")
    == Some(&json!(5))`; `"header.X-D"` → `"1"`; `request_text(None) == ""`; object → JSON text.
  - `request_conditions` — `eq` string, `gt` numeric (`"10"` vs `9`), `in`, `isNull` on missing, `iContains`; a
    `Compare` inside `evaluate_request` is an error.
  - `request_placeholders_parse` — `{{request.body.x}}` → `Placeholder::Request("body.x")`; `{{request.foo}}` and
    `{{request.}}` are template errors.
  - validate `webhook_rules`: webhook def whose first action is `set_fields` → problem `actions[0]` `needs_record`;
    `find_record` then `set_fields` → no problem; `create_record{current:true}` into the automation table then
    `assign` → ok; `create_record{current:true}` into another table → `actions[0].current` `bad_table`; a
    `stage_changed` automation using `{{request.body.x}}`, `Condition::Request` or `Source::Request` or
    `find_record` → `no_request`; webhook with `Compare` condition → `no_request` at `condition`; method DELETE →
    `trigger.method` `bad_method`; `ips: ["10.0.0.0/33"]` → `trigger.ips[0]` `bad_ip`; `perMinute: 0` and `601` →
    `bad_rate`; header name with a space → `bad_header`; secret name not matching the secrets naming rule →
    `bad_secret_name`; webhook in a template — n/a here.
  - Record-needing actions: `set_fields`, `change_stage`, `assign`, `schedule`, `notify` with any person other than
    `User`, `create_record` with `linkField`, templates using `{{field:…}}` or `{{record.id}}`, `Source::From`.
- [x] **Step 2:** run `SQLX_OFFLINE=true cargo test --lib automation` — FAIL.
- [x] **Step 3:** implement. Validation walks actions with `has_record = !webhook`; `find_record` (field must be a
  live, non-computed field of the automation table, value a valid template) and `create_record{current}` (table
  must be the automation table) set it. IP entries parse as `IpAddr` or `ipnet`-free manual CIDR (`addr/len`,
  len ≤ 32/128) — no new dependency.
- [x] **Step 4:** tests pass; `cargo clippy` clean.
- [x] **Step 5:** commit "Automations: webhook trigger model, request conditions and placeholders, find_record".

### Task 2: Storage, keys and admin hook API

**Files:**
- Create `backend/migrations/platform/20261214000003_webhooks.sql`:
  `create table webhooks (automation_id uuid primary key, tenant_id uuid not null references tenants(id) on delete
  cascade, generation integer not null default 1, key_hash bytea not null unique, created_at timestamptz not null
  default now())`; `alter table automation_jobs add column request jsonb`.
- Create `backend/migrations/tenant/20261214000011_automation_run_request.sql`:
  `alter table automation_runs add column request jsonb`.
- Create `backend/src/services/automation/hooks.rs` (register in `mod.rs`).
- Modify `backend/src/http/routes/automations.rs`, `backend/src/http/router.rs`.
- Test `backend/tests/webhooks.rs` (new).

**Interfaces — Produces (`services::automation::hooks`):**
- `pub fn derive_key(secrets_key: &[u8; 32], tenant: Uuid, automation: Uuid, generation: i32) -> String` —
  HMAC-SHA256 over `b"hook:" ‖ tenant bytes ‖ automation bytes ‖ generation (be i32)`, base64url no padding.
- `pub fn key_hash(key: &str) -> Vec<u8>` — sha256.
- `pub async fn sync(state: &AppState, automation: Uuid, is_webhook: bool) -> Result<(), AppError>` — insert the
  row (generation 1) when webhook and absent; delete when not webhook; uses the bound company id.
- `pub async fn rotate(state: &AppState, automation: Uuid) -> Result<String, AppError>` — generation+1, new hash,
  returns the key.
- `pub async fn path_of(state: &AppState, automation: Uuid) -> Result<Option<String>, AppError>` →
  `"/api/v1/hooks/<key>"`.
- `pub async fn resolve(platform: &PgPool, key: &str) -> Result<Option<(Uuid /*tenant*/, Uuid /*automation*/)>,
  sqlx::Error>`.
- Rejection stats: `pub async fn reject(state, automation, reason: &str, ip: &str)` and
  `pub async fn rejected(state, automation) -> Json` — Redis keys `{prefix}hookrej:{automation}:{yyyy-mm-dd}` (INCR,
  TTL 2 days) and `{prefix}hooklast:{automation}` (JSON `{reason, at, ip}`, TTL 2 days); Redis errors are logged and
  ignored.
- Routes (Global(AutomationsManage)): `GET /api/v1/admin/automations/{id}/hook`,
  `POST /api/v1/admin/automations/{id}/hook/rotate` → `{"path", "rejected": {"today": n, "last": {…}|null}}`; 404
  when the trigger is not webhook. `create`, `replace`, `delete` call `sync` in the same request after commit.
- Templates: `engine/templates` refuses a webhook trigger (`webhook_in_template`) — webhooks are per company.

- [x] **Step 1: failing tests** in `tests/webhooks.rs`: `hook_url_exists_only_for_webhook_automations` (create via
  API a webhook automation → GET hook 200 with path starting `/api/v1/hooks/` of 43-char key; replace with
  `record_created` → GET hook 404 and `platform.webhooks` row gone; delete → row gone);
  `rotating_changes_the_key` (path differs; `resolve(old)` none, `resolve(new)` some); `keys_are_per_company`
  (same automation id cannot collide: derive_key differs for different tenant ids — unit test in hooks.rs).
- [x] **Step 2:** FAIL. **Step 3:** implement; run prep.sh. **Step 4:** pass. **Step 5:** commit
  "Automations: webhook keys, platform index and admin hook API".

### Task 3: Running without a record

**Files:** Modify `backend/src/services/automation/{run.rs, worker.rs}`; test `backend/tests/webhooks.rs`.

**Interfaces:**
- `Job` gains `pub request: Option<Json>`; `claim()` selects it.
- `Scene` record becomes optional: `record_id: Option<Uuid>`, record/values/display empty until set; add
  `request: Option<Json>`; `Scene::render_hiding` resolves `Placeholder::Request` via `request_text`;
  `Scene::assignments` handles `Source::Request` (select → option by label or id; boolean
  `true/false/1/0/да/нет`; else the value).
- `execute_job`: for `Trigger::Webhook` require `job.request` (else skipped `no_request`), no event check, no
  per-record limit, condition via `evaluate_request`; then actions. `find_record` queries the automation table with
  system perms (`Query` filter `field eq rendered`, take 2): 1 → becomes current (refresh scene), 0 → `missing`
  stop (`Step::Stop` with reason `not_found`) or fail, 2 → fail `ambiguous`. `create_record{current}` makes the
  created record current.
- Runs insert stores `request` (sanitised already at ingress; body text truncated to 64 KiB with
  `"bodyTruncated": true`) and the final current `record_id`.
- `pub async fn dry_run_request(state, stored, request: Json) -> Result<Json, AppError>` — condition verdict,
  `find_record` result (read-only), previews; route `POST …/{id}/check` accepts `{"request": {...}}` for webhook
  automations (`{"recordId"}` otherwise; wrong one → 400 `invalid_body`).
- `worker`: `pub async fn run_now(state: &AppState, job: Job) -> Option<Outcome>` = existing `process` for a job the
  caller inserted as running (used by Task 4).

- [x] **Step 1: failing tests** (insert the job row directly, then `worker::run_due`):
  `a_request_creates_a_record_and_notifies` (create_record{current} into orders with `Source::Request` title and
  select-by-label, then `notify` user → record exists, `_createdBy` system, run `ok`, run `request` stored,
  `record_id` = new record); `find_record_updates_the_match_or_stops` (match → set_fields applied; no match →
  `skipped` with remaining actions skipped; two matches → failed `ambiguous`); `request_condition_gates_the_run`
  (false → skipped `condition_false`); `dry_run_with_a_sample_request` (no record created, previews show rendered
  request values).
- [x] **Step 2–4:** FAIL → implement (prep.sh) → pass, full `cargo test` green. **Step 5:** commit
  "Automations: webhook jobs run without a record; find_record; request values".

### Task 4: Ingress endpoint

**Files:** Create `backend/src/http/routes/hooks.rs`; modify `router.rs` (Public route, own
`DefaultBodyLimit::max(1 << 20)`), `docs/architecture/security.md` public-route list (Task 6 may do docs; the
allowlist line goes here); test `backend/tests/webhooks.rs`.

**Interfaces:** `pub async fn receive(State(state): State<AppState>, ClientIp(ip): ClientIp, method: Method,
Path(key): Path<String>, RawQuery(q): RawQuery, headers: HeaderMap, body: Bytes) -> Result<Response, AppError>`.
Order: resolve key → company active → `state.bind`/`bound_to` the company → load automation (enabled, webhook,
method) → IP list → rate (`RateLimiter::check("hook", automation, Limit::per_minute(n))`) → check (constant-time:
`subtle::ConstantTimeEq` for the header, `hmac::Mac::verify_slice` for signatures; crates `hmac`, `sha2`, `subtle`,
`base64` are already dependencies) → parse → sanitise → insert job → respond. Every
401/403/429 calls `hooks::reject`. `accepted` → 202 `{"requestId"}`; `result` → insert with `status='running'`,
`locked_until = now()+120s`, `attempts=1`, `tokio::spawn(worker::run_now)`, `timeout(10s)` on its handle; then the
run by `job_id` → 200/422/202 bodies from the spec. Responses carry `Cache-Control: no-store`.

- [x] **Step 1: failing tests** — the five Review Focus items plus: `key_only_post_creates_a_record` (202, then
  `run_due` → record exists); `header_check` (missing/wrong → 401, right → 202); `hmac_kc_and_github` (helper
  computes signatures with the `hmac` crate); `ip_list` (test client IP via `x-forwarded-for` with
  `trust_proxy_headers=true` in test config, or a non-matching list → 403); `rate_limit` (perMinute 2 → third 429);
  `wait_mode_returns_the_record` (200 with `record.table/id`; failing action → 422 `failed`);
  `form_and_text_bodies`; `unknown_disabled_wrong_method_all_404_alike` (same status and body);
  `rejections_are_counted` (GET hook shows `today` ≥ 1 and last reason).
- [x] **Step 2–4:** FAIL → implement (prep.sh) → pass; full suite, clippy, fmt. **Step 5:** commit
  "Automations: inbound webhook endpoint with key, header and HMAC checks".

### Task 5: Frontend

**Files:** `frontend/src/lib/automations/{form.ts, catalog.ts, text.ts}` (+ tests), `frontend/src/lib/api/types.ts`,
`frontend/src/lib/i18n/automations.ts`, `frontend/src/components/admin/automations/{editor.tsx, actions.tsx,
inputs.tsx, dry-run.tsx}`, new `components/admin/automations/hook.tsx`.

**Interfaces — Consumes:** Task 1 JSON shapes; Task 2 hook API; Task 3 check body `{"request": …}`.

- [x] **Step 1: failing vitest tests:** form ⇄ JSON for the webhook trigger (all check kinds, defaults), request
  conditions in the flat list (`Из запроса: путь`), `Source::Request` rows, `find_record` action, `current` flag;
  pre-send check flags an empty request path and an empty secret name; trigger summary «Входящий запрос POST».
- [x] **Step 2–4:** implement:
  - trigger picker option «Входящий HTTP-запрос» with method, check radio (key / header with header name + secret
    select from `/admin/secrets` / HMAC with secret + format), IPs textarea (one per line), per-minute number,
    respond radio; for a saved automation the hook block: full URL (`location.origin + path`), «Скопировать»,
    «Сменить ключ» (confirm sheet: «Старый адрес перестанет работать»), rejection line; before first save: «Адрес
    появится после сохранения»;
  - condition rows: source switch «Поле записи / Из запроса» (only «Из запроса» for webhook automations);
  - value source «Из запроса» with a path input; «Вставить поле…» offers `request.body.…` / `query` / `header` /
    `method` / `ip` items for webhook automations;
  - action «Найти запись» (field, value template, «Если не найдена: Остановить / Ошибка»); «Создать запись»
    checkbox «Дальше работать с созданной записью» (only in webhook automations);
  - dry run for webhook automations: a JSON textarea «Пример тела» (+ optional query string), sends
    `{"request": {"body", "query", "headers": {}}}`;
  - problem codes from Task 1 with Russian text; HMAC help text with the signing recipe (header names and
    `HMAC(секрет, время + "." + тело)`), GitHub format note «без защиты от повтора».
- [x] gates green; Playwright smoke: create webhook automation, copy URL, `curl` it with HMAC, record appears,
  journal shows the run with the request. **Step 5:** commit "frontend: inbound request trigger".

### Task 6: Docs

**Files:** `docs/decisions.md` (ADR-0026 «Inbound webhook trigger»), `docs/architecture/automations.md` (section
«Inbound requests»), `docs/architecture/security.md` (public route, key derivation, checks), `docs/architecture/
api.md` if it lists routes, `docs/product/requirements.md` (AUTO-8…), `docs/frontend/screens.md`; tenset repo:
tick this plan, note in Plan 3 follow-ups that «Публичная форма» remains.

- [x] write; commit "Docs: inbound webhook trigger (ADR-0026)"; push both repos.

## Progress

- Tasks 1–4 done (king_crm `c7ed28f`, `ab75646`, `191ef01`, `b20dbc1`; 358 backend tests green). Deviations: the hook
  path is exempt from the CSRF header; `platform.webhooks` key is `(tenant_id, automation_id)`; the first key
  generation is random (switching an automation away from webhook and back does not revive an old URL); refusals
  answer `401 unauthenticated`; request conditions use the existing operator names (`icontains`).
- Task 5 done (`e8ba817`): editor, hook block, request rows, «Найти запись», dry run with a sample request; e2e
  with a real HMAC-signed curl passed (record created, replay and bad signature → 401, rotation, journal).
- Task 6 done: ADR-0026, AUTO-8/9, automations page, screens. The journal API now returns the stored request.
- Later: «Публичная форма» (AUTO-9), multipart uploads, webhook triggers in templates.
