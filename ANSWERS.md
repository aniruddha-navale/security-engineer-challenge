# Written answers: Tasks 2 and 3

Rule: `PCI-LOG-001`, cardholder data in application logs. Items marked **in code** are implemented and tested in this repo. Items marked **design** describe the platform around it.

## Task 2: Make it production-grade

### Rule metadata (in code: `rules/pci/pci_log_001/rule.yml`, validated by `detectlib/metadata.py`)

| Field | Value |
|---|---|
| ID, version | `PCI-LOG-001`, `1.0.0` |
| Severity | High by default. Each alert computes its own on the Critical/High/Medium/Low scale below |
| Framework mapping | MITRE ATT&CK T1654 Log Enumeration (Discovery) and T1213 Data from Information Repositories (Collection). PCI DSS v4.0.1 Req 3.3.1, 3.4.1, 3.5.1, 6.5.5 |
| Owner | `detection-engineering` |
| Data source | Application logs from the central log pipeline |
| Runbook | `https://runbooks.example.internal/detections/PCI-LOG-001` |
| Dedup window | 60 minutes |

- This is a hygiene rule, so the ATT&CK mapping names the techniques that the exposure enables, not attacker behaviour the rule observes. The PCI DSS mapping is the direct one.
- `rule.yml` is validated every time the rule loads: a missing field, a malformed ATT&CK ID, a bad runbook URL or a leftover TODO fails the build, so metadata cannot rot unnoticed.
- `python tools/catalog.py --attack-layer layer.json` turns every rule.yml into an ATT&CK Navigator layer, so coverage is computed, not claimed.

### False-positive handling as code (in code: `rules/pci/pci_log_001/suppressions.yml`, loaded by `detectlib/suppressions.py`)

- Three structural layers need no allowlist at all: token shape, Luhn, scheme IIN and length.
- The allowlist is a YAML file next to the rule, so the owning team can review it without reading Python. The loader turns it into `Suppression` records and rejects any entry that breaks policy. Each has named fields, an optional component, a reason, an owner, a ticket and an expiry of at most 12 months.
- Changing it is a pull request. CODEOWNERS sends it to detection engineering, and to the owning team when the entry names their service.
- Tests pin the scope. A value suppressed by SUP-001 fires in another component, in another field, and the day after expiry. Every allowlisted value fires again when its entry is removed.
- Card-labelled fields (`pan`, `card_number`) can never be allowlisted. The loader rejects them and a test enforces it.
- Every suppressed candidate records its reason (`luhn`, `unknown_iin`, `allowlist:SUP-001`). Those become per-layer and per-entry metrics.
- Expiry fails closed. An expired entry stops applying and the rule gets louder. `python tools/check_suppressions.py` checks every rule's allowlist and warns 30 days ahead in CI and in a nightly build.

### Alert output (in code: `detectlib/alerting/`, routing in `config/routing.yml`)

**Severity sets the response, and only Critical pages.**

| Severity | Fires when | Routed to |
|---|---|---|
| Critical | Full PAN and a verification code on the same line | PagerDuty security on-call, `#sec-incidents-pci`, owning team channel |
| High | Full PAN: Luhn-valid, known scheme IIN, valid length | `#sec-alerts-pci`, security ticket, owning team channel |
| Medium | CVV alone, a mask showing more than first6/last4, or a Luhn-valid unknown issuer in a card-labelled field | Ticket for the owning team |
| Low | Published test PAN outside prod | Weekly digest to the owning team |

**Dedup and grouping**

- The dedup key is a hash of rule, environment, service, component, and the kind and field of each finding. It deliberately excludes the card number.
- One key means one leaking log statement, which means one fix and one owner.
- Within the 60-minute window, alerts with the same key collapse into one with `count`, `distinct_cards`, `first_seen` and `last_seen`. A test sends 500 lines for 50 cards and expects one alert.
- Design: later windows update the open ticket and Slack thread for that key, and do not open new ones.

**Enrichment**

- Where: environment, service, component, field name.
- Who: owning team channel from the service catalogue. Unknown services fall back to security triage.
- Why it fired: the signals, for example `luhn, iin:visa, len:16, field:card`.
- How much: line count and distinct cards, counted by HMAC fingerprint.
- What next: runbook link and the first three containment steps.

**The alert never contains what it detects**

- Evidence is the log line with every candidate re-masked to first6/last4 and every CVV replaced.
- Suppressed candidates are masked too, in case an allowlist entry is wrong.
- Cards are counted with a keyed HMAC. With no key configured there is no fingerprint; the code never falls back to a plain hash, because PANs can be brute-forced.
- Without this, the alert would copy cardholder data into Slack and the ticket system and pull both into PCI scope.

**What the responder sees** (real output of `PAN_FINGERPRINT_KEY=demo python -m rules.pci.pci_log_001 rules/pci/pci_log_001/tests/fixtures/app.log --service checkout-svc --mode active --slack`):

```text
🔴 *[Critical] Cardholder data in application logs: CheckoutParser (checkout-svc/prod)*
*What:* pan + cvv in `card`, `cvc` - 1 line(s), 1 distinct card(s), 2026-11-02T14:20:30Z to 2026-11-02T14:20:30Z
*Why it fired:* luhn, iin:visa, len:16, field:card, sad-keyword:cvc
*Sample (redacted):* `2026-11-02T14:20:30Z DEBUG CheckoutParser request body card=411111******1111 exp=08/29 cvc=***`
*Owner:* #team-payments  *Runbook:* https://runbooks.example.internal/detections/PCI-LOG-001
*Do now:* 1) stop the log statement (component and field above)  2) purge the affected log indices and archives  3) scope by distinct cards and tell the PCI lead
```

**Actionable instead of noise means:**

- One alert per thing to fix, not one per event.
- The message answers what, where, how much, who owns it and what to do first.
- It explains why it fired, so a wrong alert is recognised in seconds.
- It is safe to forward.
- Every closed alert gets a disposition (true positive, benign, false positive), and that feeds the metrics in the Task 4 memo.

## Task 3: Ship it like software

### The pipeline (in code: `.buildkite/pipeline.yml`)

| Stage | What runs | Blocks when | How app code already ships |
|---|---|---|---|
| Lint | `ruff`, format check, `tools/check_suppressions.py` (validates every allowlist) | Style error, missing metadata, expired suppression | PR build |
| Unit test | `pytest`: TP and FP fixtures, redaction, routing | Any fixture regresses | PR build, green before merge |
| Validate | Replay of the sample log. Backtest of this commit against main's rule on 7 days of production logs | Any alert main raises that the PR loses, or more new alert groups per day than the budget | PR build, report posted on the PR |
| Peer review | Pull request with CODEOWNERS | No approval. Main is protected | PR review |
| Build | Merge to main builds one bundle and records its digest | n/a | Build once |
| Promote | The same bundle goes to staging in active mode, then an end-to-end canary runs | The canary alert does not arrive | Promote the same build |
| Deploy | A block step takes the Change Request ID. The CR must be approved and name the bundle digest. The same bundle goes to prod, in shadow mode by default | CR missing, not approved, or digest mismatch. Canary fails | CR for prod, pipeline identity only |
| Roll back | Demote to shadow, or redeploy the last good bundle | n/a | Same pipeline, pre-approved standard change |

- Trunk-based: short-lived branch, small PR, merge to main. There are no long-lived rule branches.
- Design: a PR that changes rule logic must also change fixtures, enforced by a CI check on the diff.
- The backtest runs on a dedicated agent queue with read-only access to the log sample.
- Design: deploys run as the pipeline's own narrow workload identity. Nobody edits rules in a console.

### Rolling out without flooding on-call

1. **Shadow first.** A new or changed rule runs in prod for at least 7 days in shadow mode. It evaluates and records, and notifies nobody. Shadow is the default in code, and a test asserts a shadow alert never routes to a human.
2. **Read the shadow report.** Alert groups per day, top dedup keys, and a triage of every group. Noisy numeric fields become scoped suppressions through a PR.
3. **Promote on evidence.** Going active redeploys the same bundle with `mode=active` through the same gate, with the shadow report on the CR. Entry criteria: canary green for 7 days, at least 90% precision on shadow groups, and at most 5 new groups per day.
4. **Ramp.** For the first 48 hours, pages go to the engineer who shipped the rule, not to the shared on-call.
5. **Changed rules run side by side.** The new version shadows the active one. Alerts only the old one raises are possible new misses; alerts only the new one raises are possible new noise. Swap when both lists are explained.

### Rolling back

- **Fast, in seconds:** demote the rule to shadow. It keeps recording, so there is no evidence gap while it is fixed.
- **Full:** redeploy the last good bundle from the store through the rollback pipeline, under a pre-approved standard change. Nothing is rebuilt.
- The allowlist ships inside the bundle, so a bad suppression rolls back the same way.

### What stops a bad detection from shipping

**Alert storm**

- The backtest budget fails the PR before anyone is paged.
- Shadow by default.
- Grouping by code path, plus a per-rule hourly notification cap.
- A circuit breaker: a rule over its budget is demoted to shadow automatically, and its owner is told.

**Silent false negative**

- Every finding kind has TP fixtures, and the sample log is replayed with exact expected results.
- The backtest lists alerts lost against main. Each one must be explained in the PR.
- An end-to-end canary runs at every deploy and hourly in prod. A synthetic service logs a reserved test PAN, and the expected alert goes to a heartbeat sink, never to people. Two missed canaries page the rule owner.
- The canary catches what unit tests cannot: a changed log format, a dropped log source, a broken deploy.
- Log-source health: a service whose log volume falls to zero raises its own alert.
- Suppressions cannot quietly widen. They are field-scoped, expiring, reviewed, and monitored by hit count.
