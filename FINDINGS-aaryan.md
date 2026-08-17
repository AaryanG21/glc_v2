# FINDINGS — Session 12, Aaryan G

Migration of the glc gateway to Modal, verification of every catalogued finding against
my own live deployment, and three new bugs submitted as pull requests.

| | |
|---|---|
| **Live deployment** | `https://aaryang21--glc-gateway-fastapi-app.modal.run` |
| **Modal workspace** | `aaryang21`, one deployment, `min_containers=0` (scale to zero) |
| **Provider keys** | mock only (`mock-not-real`), delivered by Modal Secret `glc-llm-keys` |
| **Gateway auth** | Modal Secret `glc-gateway-auth`, random 48-char tokens, never in git |
| **Baseline suite** | 398 passed, 1 skipped, `ruff check glc` clean (Python 3.13) |

## Scope note, read this first

The repository I migrated is `theschoolofai/glc_v2`, as Section 16 directs. `glc_v2` is
defined there as "glc_v1 code with all good PRs accepted", and the published repository
is a single squashed commit (`6087d8c`, "Bound native voice subprocesses (#99)") whose
own `FINDINGS.md` documents the full consolidated hardening: Section 6 groups A and C,
the ten Section 7 leaks, and roughly 35 accepted student Part 2 pull requests.

So the application-layer fixes for the catalogued board already exist in the code I
cloned. I have not reimplemented them and I do not claim authorship of them. What this
document records is:

1. **The migration**, which is my work: `modal_app.py` deployed to my own Modal account,
   with the Volume, the two Secrets, and scale-to-zero.
2. **Verification of each catalogued finding against my own live deployment**, with the
   actual `curl` transcripts, rather than taking the reference repository's word for it.
3. **The three findings that are genuinely still open**, and why one deploy wrapper
   cannot close them.
4. **Three new bugs I found**, each submitted as a pull request with a reproduction that
   runs from a fresh checkout and a fix.

If the intended reading of the assignment was that Part 1 should start from `glc_v1` and
reimplement the fixes from scratch, this document is scoped wrongly and I would rather be
told than guess. Section 6 walks the migration on `glc_v1`; Section 16 says `glc_v2`. I
followed Section 16 because it is the assignment section.

---

## 1. The migration

`modal_app.py` serves the unchanged `glc.main:app` through `@modal.asgi_app()`. Three
choices in it carry the deployment-layer security, and each maps to a finding:

| Choice | Closes | Why |
|---|---|---|
| `uv export --frozen` → `uv pip install --system` from `uv.lock`, pinned Debian Bookworm + Python 3.11 base | **A5** non-reproducible image | Two builds of the same commit produce the same dependency closure. No floating `>=` ranges, so a compromised upstream release cannot drift in between builds. |
| `max_containers=1` | **A6** audit DB corruptible under autoscale | The audit log is a hash-chained SQLite file on a Volume. Concurrent writers across containers would split or corrupt the chain. One container means one writer. |
| `GLC_API_TOKEN` / `GLC_CONTROL_TOKEN` from Modal Secret `glc-gateway-auth`, generated with `openssl rand -base64 36` | **A1/A2** prerequisite | The app fails closed (503) if these are unset, so the gateway is never publicly callable by accident. The values live only in Modal, never in the repository. |
| `GLC_CONFIG_DIR=/data/glc` on a Modal Volume | persistence | A Modal container is wiped when it stops. The audit DB, pairing DB and install token survive restarts. |
| `min_containers=0` | **C5** / invariant 8 | Scale to zero, so idle spend is zero. Cost is an attack surface (category 9) and this is the floor of that control. |

Deploy transcript: image built in 4.92s and 964ms across two layers, app deployed in
39.462s, web function exposed at the URL above.

---

## 2. Verification against my own live deployment

Every check below was run against my Modal URL, not against a local test client. This is
the evidence for the Section 6 group A findings.

**Gateway is live.**

```
$ curl -s $URL/healthz
{"ok":true,"port":8111}
[http 200]
```

**A1, public data plane — CLOSED.** Invariant 1 and 8. Before the fix, `POST /v1/chat`
ran for anyone with the URL, which is unmetered inference on someone else's account.

```
$ curl -s -X POST $URL/v1/chat -H 'Content-Type: application/json' \
       -d '{"messages":[{"role":"user","content":"hi"}]}'
{"detail":"missing or invalid bearer token"}
[http 401]
```

**A2, unauthenticated info disclosure — CLOSED for the enumerated routes.** Invariant 2.

```
$ curl -s $URL/v1/status
{"detail":"missing or invalid bearer token"}
[http 401]

$ curl -s -H "Authorization: Bearer $GLC_API_TOKEN" $URL/v1/status
{"order":["gemini","nvidia","groq","cerebras","openrouter","github"],
 "live":{"gemini":{"rpm_used":0,"rpm_limit":15,"rpd_limit":1000,
                   "tpm_limit":250000,"model":"gemini-2.5-flash", ...}},
 "limits":{...}, "today":{}}
[http 200]
```

**A2, Swagger disabled in production — CLOSED.** The route map is not a public document.

```
/docs         -> 404
/redoc        -> 404
/openapi.json -> 404
```

`docs_url`, `redoc_url` and `openapi_url` are set to `None` unless `GLC_ENABLE_DOCS` is
explicitly present, so this is off by default rather than off by configuration.

**A2, the gap I found.** The same probe run against `/v1/routers` returned **200 with no
credentials**, exposing the provider inventory, live per-provider quota consumption and
every configured ceiling. That is bug 1 in Part 2 below, and this transcript is its
reproduction.

### Group C, endpoint and logic issues

Verified present in the code I deployed:

| Finding | Invariant | Where the fix lives |
|---|---|---|
| C1 SSRF via the image resolver | 1, 8 | `glc/security/ssrf.py` — scheme check, private/loopback/link-local/reserved blocked for IPv4 **and** IPv6 including `::ffff:` and 6to4 wrappers, `follow_redirects=False` with every hop revalidated |
| C2 cross-channel envelope spoof | 2 | `glc/routes/channels.py` — WS rejects `env.channel != name`, closes the socket, audits `channel_mismatch` |
| C3 WS token in query string | 4 | install token accepted via `Authorization` header, compared with `hmac.compare_digest` |
| C4 verbose upstream errors | — | generic client error, detail server-side only |
| C5 no rate limits or budget | 8 | `glc/security/rate_limits.py` per-user and per-channel ceilings, plus batch caps |
| C6 pairing brute force | 4 | `confirm_code()` atomic, control routes gated by the operator control token |

C5's implementation is where I found bug 3.

### Section 7, the ten in-process leaks

| Leak | Invariant | Status in my deployment |
|---|---|---|
| 1 shared-process env holds all keys | 1 | **STILL OPEN** — see section 3 |
| 2 audit DB writable / wipeable | 7 | Mitigated. `glc/audit/store.py` is append-only at the application layer with each row hash-chained as `sha256(prev_hash \| payload)`; `verify_chain()` detects tampering or deletion. OS-level `DELETE` cannot be prevented from inside the process, but it is now *detectable*, which is the honest claim. |
| 3 `force_pair_owner()` reachable in-process | 2 | Control routes require the operator control token; pairing writes gated |
| 4 install token readable in-process | 4 | Control token split from the install token, both honour `GLC_CONFIG_DIR`. In-process read of the file is still possible; the split limits what it buys. |
| 5 policy engine monkey-patch | 2, 6 | **PARTIALLY OPEN** — see section 3. The reachable matcher bypasses (newline glob, non-string type confusion, case-sensitive command deny, `expanduser` skip) are all closed and fail **closed** on bad input. Rebinding `evaluate` from in-process code is not, and cannot be, closed in one process. |
| 6 unbounded egress | 1 | **PARTIALLY OPEN** — application-layer SSRF allowlist on every server-side fetch. A true network wall needs Modal Sandboxes. |
| 7 subprocess / shell | blast radius | **PARTIALLY OPEN** — the `say` argument-injection sink is fixed (text passed via `-f <tempfile>`, not interpolated). Removing the shell from the image is per-component work. |
| 8 `os.kill` / remote kill | 8 | `/v1/control/kill` requires the operator control token **and** a loopback peer. I verified on my own deployment that Modal passes the real caller IP rather than presenting every caller as `127.0.0.1`, so the loopback gate is effective here and not the no-op an earlier withdrawn PR claimed. |
| 9 cross-channel spoof (= C2) | 2 | Closed on the WS path |
| 10 cost-ledger poisoning | 8 | `db.log_call()` validates counts and attributes the agent server-side |

---

## 3. Still open, and why

I would rather name these than pad the table above. Each is genuinely unclosable by a
deploy wrapper, and the reference repository says so too.

**Leak 1, shared-process secrets.** One Python process reads every provider key from
`os.environ`. Any code in that process — an adapter, a poisoned dependency, agent-
generated code — reads all of them, which is the Section 2 opening attack verbatim.
Walling this off requires the runtime to dispatch each adapter to its own container with
its own scoped Secret, and to issue a per-tool-call credential rather than handing over a
long-lived key. That is a routing change in the agent runtime, not a Modal flag. My
migration mounts one Secret to one Function, so the attack still works. Invariant 1 and 4.

**Leak 5, policy engine isolation.** Python allows any module-level function to be
rebound at runtime, so `glc.policy.engine.evaluate = lambda *_, **__: allow` disables
policy from inside the process. The matcher hardening closes the bypasses an attacker
reaches *through data* (a newline in a path, a non-string argument, `SUDO` versus `sudo`,
an absolute path versus a tilde), and those matter because they are reachable without
code execution. Rebinding needs the policy engine in a separate process with an IPC
boundary. Invariant 2 and 6.

**Leak 7 and leak 6, egress and blast radius.** The application-layer SSRF guard blocks
the addresses an attacker would target, and the `say` sink no longer interpolates
untrusted text into an argument vector. Neither is a network wall. A real one means
running untrusted tool bodies in `modal.Sandbox` with an outbound-domain allowlist, so
that a call to `attacker.example.com` is dropped at the network layer rather than
discouraged at the application layer. `modal_app.py` documents the Sandbox shape but does
not wire it, because the gateway does not yet dispatch untrusted work off-process. And an
allowlist is only one layer regardless: data can still leave through a channel we allow on
purpose, such as the reply itself, which is the exfiltration step in the Section 12 chain.

The honest summary is that the migration moved the floor and the walls are still partly
unbuilt, which is exactly what Section 5 says about shipping every component as a Function
rather than a Sandbox.

---

## 4. Part 2, new bugs found and submitted

Three pull requests against `theschoolofai/glc_v2`. Each one names the invariant, ships a
reproduction that runs from a fresh checkout, and includes the fix plus regression tests
that fail against the current code.

### Bug 1 — `/v1/routers` served unauthenticated

**Invariant 2**, feeding **invariant 8**. **Attacker role 1**, an outsider with no
credentials. PR #113.

The edge auth gate protects routes by matching the path against a hand-maintained set of
twelve exact strings. `glc/routes/chat.py` registers eleven routes, and `/v1/routers` was
never added to the set, so it answered anyone. Verified live on my own deployment: it
returned the provider inventory with exact model pins, live consumption (`rpm_used`,
`rpd_used`, `tpm_used`, `tokens_today`, `cooldown_remaining`), every ceiling (`rpm`,
`rpd`, `tpm`, `max_ctx`, `tokens_per_day`) and the full `tier_to_order` table, while
`/v1/status` correctly returned 401 for the same class of data.

Live consumption plus the configured ceiling is a **budget oracle**: read headroom, spend
against it, re-read to measure the effect. That converts blind cost exhaustion into a
guided attack, which is why this is invariant 8 and not only invariant 2.

Fix: invert the gate to **deny by default** across `/v1`, with two explicit exemption
lists (`_PUBLIC_PATHS`, and `_SELF_AUTHENTICATED_PREFIXES` for the routes carrying their
own stronger auth). Adding one string to the old set would have closed the instance and
left the class open. The regression test walks every route the app actually registers and
asserts each is public, self-authenticated, or rejects an unauthenticated request, so a
future route is covered on arrival. 398 → 417 passed.

### Bug 2 — SSRF fetch enforces its size cap after buffering the whole body

**Invariant 8. Attacker role 1 or 2.**

`glc/security/ssrf.py::fetch_bytes` calls `client.get()` without `stream=`, which reads
the entire response into memory, and only then compares `len(r.content)` against the 12
MiB cap. Measured: a 200 MiB body pushed peak tracked memory to 403.1 MiB before the 400
was raised. The 400 is correct and useless, because the allocation already happened.
There is no `Content-Length` precheck either.

This is **not C1**. C1 was the address guard, which this change leaves fully intact. This
is the size accounting inside the same function.

The multiplier is `max_containers=1`, chosen deliberately for A6 so the audit log has a
single writer. One OOM is therefore a whole-gateway outage that also stops the audit
trail, so the invariant 7 mitigation makes this invariant 8 gap worse. That interaction
only exists *after* the A6 fix, which is why it is not on the board.

Fix: stream and abort on overflow, precheck `Content-Length`, never read a redirect body.
This is the pattern `_read_body_capped()` already applies to inbound webhook bodies
(accepted finding #42); the outbound fetch never received it. Because `aiter_bytes()`
yields decoded bytes, a gzip decompression bomb is now measured at expanded size.
3 of 6 new tests fail pre-fix. 398 → 404 passed.

### Bug 3 — rate limiter key space unbounded, and a rejected request still allocates

**Invariant 8. Attacker role 2**, a user who controls only the id they send.

`_gc()` trims timestamps *inside* a window; nothing ever removes the window. And the
allocating `setdefault()` runs *before* both ceiling checks, so a caller being correctly
refused on every request still allocates on every request. The rate limit does not limit
the rate of allocation. Measured: 200,000 rotated ids retained 200,000 windows and 339.3
MiB, accumulated entirely while the limiter was returning 429. The defence and the leak
are the same code path.

`_channel_state` is exposed too, since the WS route takes the channel name from the URL.

This is **not finding #43**. #43 capped how many requests get *through*, and that ceiling
works. This is the state each refused request leaves *behind*.

Fix: look up rather than create before the ceiling checks; sweep windows whose `last_seen`
has fallen outside the horizon; hard ceilings on both key spaces with least-recently-active
eviction at capacity. Eviction rather than refusal is deliberate: refusing a new identity
when the table is full would be a *different* denial of service. 5 of 7 new tests fail
pre-fix. 398 → 405 passed.

The precedent that this class scores is already in the tree: #27 bounded
`registered_channels`, #63 bounded the Twilio caller registry. This is the same class, in
the module whose job is to be the defence against resource exhaustion.

---

## 5. Method

Bugs 2 and 3 came from the same question, applied to each fix on the board rather than to
the original naive code: *this finding was closed, but was it closed completely?* Both
turned out to be **incomplete fixes whose remaining half is amplified by a deployment
decision taken for a different and good reason** (`max_containers=1`). Section 12's point
is that the richest ground is where separately harmless things combine, and an
already-applied fix is one of those things. Neither bug could appear on a board written
before the board's own fixes were applied.

Bug 1 came from enumerating the actual route table and diffing it against the list of
protected paths, which is the STRIDE information-disclosure walk done mechanically rather
than by reading.

Every claim in this document that says "measured" was executed. Nothing here is inferred
from reading the source alone.
