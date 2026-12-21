# Security Engineer Challenge: detection as code

[![CI](https://github.com/aniruddha-navale/security-engineer-challenge/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/aniruddha-navale/security-engineer-challenge/actions/workflows/ci.yml)

My solution to a security engineer hiring challenge: build a security detection and run it like software, with tests, review, a deployment pipeline and a plan to keep it healthy.

The detection is **PCI-LOG-001, cardholder data in application logs**. It finds payment card numbers and CVV codes leaked into logs, and sends one masked alert per leaking code path. The repo is laid out the way a detection team keeps many rules: one folder per rule, a shared library, config as data, and repo-wide checks so the structure holds as rules are added.

All log lines are synthetic, and every card number is a published test number or generated from one.

## Where the tasks are

| Task | Where |
|---|---|
| 1. Detection with tests | [`rules/pci/pci_log_001/`](rules/pci/pci_log_001/): logic in `rule.py`, tests and fixtures in `tests/`, reasoning in its [README](rules/pci/pci_log_001/README.md) |
| 2. Production-grade | Metadata in `rule.yml`, allowlist in `suppressions.yml`, alert output in `detectlib/alerting/`, routing in `config/routing.yml`. Written answers in [`ANSWERS.md`](ANSWERS.md) |
| 3. Ship it like software | [`.buildkite/pipeline.yml`](.buildkite/pipeline.yml), [`CODEOWNERS`](CODEOWNERS), [`ANSWERS.md`](ANSWERS.md) |
| 4. Keep detections healthy | [`MEMO.md`](MEMO.md), plus `tools/` (scaffold, catalogue, expiry check) and `tests/test_repo_hygiene.py` |

## Layout

```text
.
├── rules/                          one folder per rule, grouped by domain
│   └── pci/
│       └── pci_log_001/
│           ├── rule.py             ONLY this rule's logic: regexes, judges, severity
│           ├── rule.yml            metadata: severity, owner, ATT&CK, PCI DSS, runbook, routing
│           ├── suppressions.yml    allowlist: field-scoped, owned, ticketed, expiring
│           ├── runbook.md          what the responder does
│           ├── README.md           how the rule decides, precision vs recall
│           ├── cli.py, __main__.py python -m rules.pci.pci_log_001 ...
│           └── tests/              TP + FP fixtures and tests
│
├── detectlib/                      shared library, written and tested once
│   ├── engine.py                   BaseDetector: detect() for every rule
│   ├── events.py                   LogEvent: one parsed log line
│   ├── findings.py                 Finding: a candidate and its verdict
│   ├── metadata.py                 loads + validates rule.yml
│   ├── suppressions.py             loads + validates suppressions.yml, expiry check
│   ├── registry.py                 finds every rule folder
│   ├── cards/                      Luhn, IIN table, test PANs, first6/last4 masking
│   ├── alerting/                   Alert, redaction, dedup/grouping, routing
│   └── tests/
│
├── config/                         data shared by rules, changed without code
│   ├── card_schemes.yml            IIN ranges and lengths (owned by payments)
│   ├── test_pans.yml
│   ├── routing.yml                 severity -> PagerDuty / Slack / ticket / digest
│   ├── service_owners.yml          service -> owning team channel
│   └── environments.yml
│
├── tools/
│   ├── new_rule.py                 scaffold a new rule folder
│   ├── check_suppressions.py       CI: validate every allowlist, fail on expiry
│   └── catalog.py                  list rules, export an ATT&CK Navigator layer
│
├── tests/test_repo_hygiene.py      checks every rule folder meets the standard
├── .buildkite/pipeline.yml         lint -> test -> validate -> build -> staging -> CR -> prod
└── CODEOWNERS                      who approves which change
```

## What changes where

| You want to | You change | Reviewed by |
|---|---|---|
| Suppress a noisy numeric field | `rules/<domain>/<rule>/suppressions.yml` | Detection engineering + owning team |
| Change a rule's severity, owner or ATT&CK mapping | `rule.yml` | Detection engineering |
| Change detection logic | `rule.py` + a new test fixture first | Detection engineering |
| Add a card scheme or BIN range | `config/card_schemes.yml` | Payments |
| Rename a Slack channel or pager | `config/routing.yml` (every rule picks it up) | Detection engineering + on-call leads |
| Fix redaction, dedup or routing logic | `detectlib/` (fixed once for every rule) | Detection engineering |
| Add a new rule | `python tools/new_rule.py ...` | Detection engineering + domain owner |

## Run it

Python 3.10+. Runtime dependency: `pyyaml`, pinned in `requirements.txt` so every environment runs the version CI tested. Dev: `pytest`, `ruff`.

```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
python -m pip install -r requirements-dev.txt

pytest                                                  # 180 tests, under a second
ruff check . && ruff format --check .                   # lint

# The rule on the sample log
python -m rules.pci.pci_log_001 rules/pci/pci_log_001/tests/fixtures/app.log --explain
python -m rules.pci.pci_log_001 rules/pci/pci_log_001/tests/fixtures/app.log --mode active --slack

# Repo tools
python tools/check_suppressions.py                      # fails if an allowlist entry expired
python tools/catalog.py                                 # every rule, owner, ATT&CK mapping
python tools/catalog.py --attack-layer layer.json       # open in ATT&CK Navigator
python tools/new_rule.py CLOUD-DEPLOY-001 --domain cloud --name "Deploy outside the pipeline"
```

Run every command from the repo root.

**VS Code:** open the folder, install the recommended extensions when prompted, and select the `.venv` interpreter. Tests appear in the Testing panel. The Run and Debug panel has launch configurations for the sample-log replay, the Slack output and the expiry check.

## Tests

| Suite | What it proves |
|---|---|
| `rules/pci/pci_log_001/tests/` | The rule: TP and FP fixtures, the sample log, allowlist scope and expiry, severity, redaction, dedup, routing, CLI |
| `detectlib/tests/` | Shared blocks: Luhn, IIN table, and that every loader rejects a broken `rule.yml`, `suppressions.yml`, routing or card table |
| `tests/test_repo_hygiene.py` | Every rule folder has metadata, allowlist, runbook, README, tests and fixtures, a matching folder name, a CODEOWNER, and starts in shadow mode |

## Placeholders

Runbook URL, Slack channels, team handles and `SEC-` ticket numbers are illustrative. In `.buildkite/pipeline.yml` the lint, test, replay and catalogue steps run as written; `detectctl` stands in for the detection platform's deploy CLI.
