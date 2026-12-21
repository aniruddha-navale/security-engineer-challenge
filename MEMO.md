# Memo: Keeping detections healthy

**To:** Head of Security, Engineering leads
**From:** Detection Engineering
**Re:** Task 4, how we keep a growing rule set trustworthy

## Summary

We treat each detection as a small product with an owner, tests, a health score and a retirement path. Three commitments follow: measure every rule with the same five numbers, compute coverage instead of asserting it, and make the well-built rule the cheapest one to write.

## 1. Measure quality with five numbers per rule

| Metric | How we get it | Target | What happens on a miss |
|---|---|---|---|
| Precision | Analyst disposition on every closed alert: true positive, benign, false positive | 90% or better for anything that pages | Below 70% for two weeks: the rule drops to ticket-only until its owner tunes it |
| False-positive load | False alerts and analyst minutes per rule per week | Within each rule's alert budget | The noisiest five rules are reviewed every week |
| Mean time to detect | Event time to alert time, measured hourly by synthetic canaries and in every incident review | p95 under 5 minutes | A slow or failed canary pages the rule owner |
| Coverage | Share of catalogued services whose logs arrive, parse and pass a canary. Share of priority threat scenarios with a tested rule | 100% of PCI-scoped services | An uncovered PCI service fails its go-live checklist |
| Staleness | Days since the rule last caught something real, passed a canary, or was reviewed | Nothing untouched for 180 days | Retest, merge or retire |

A rule counts towards coverage only if its canary passed in the last 24 hours. A rule that exists but cannot fire is not coverage.

## 2. Grow coverage without the rule set rotting

- **One rule, many services.** Rules are written against a normalised log schema and the service catalogue, not copied per service. A new service inherits every relevant rule when its logs are onboarded, and counts as covered when its canary fires end to end.
- **Nothing is ownerless or permanent.** Every rule and every suppression has an owner and a review date. Suppressions expire and fail closed.
- **Retire on purpose.** Rules move through shadow, active and deprecated. Removing a dead rule counts as progress.
- **Every incident ends in a fixture.** A miss, a false positive or a near miss becomes a test case first and a rule change second.
- **Push fixes upstream.** When a hygiene rule keeps firing, the lasting fix is prevention, such as masking in the shared logging library. The detection stays as the safety net.

## 3. Make the good detection the easy path

- **A scaffold.** One command, `python tools/new_rule.py CLOUD-DEPLOY-001 --domain cloud --name "..."`, creates the rule folder with its metadata, allowlist, runbook and failing TP and FP test stubs. CI stays red until they are filled in.
- **A shared library.** `detectlib/` provides parsing, enrichment, redaction, dedup, routing and `detect()` through `BaseDetector`. Authors write only `evaluate()`, the logic that is new.
- **A fast loop.** Tests run in under a second, a replay command explains every verdict, and a bot posts the backtest result on the pull request.
- **Safe defaults.** New rules start in shadow, metadata is linted, and rule-only changes use a pre-approved standard change, so the compliant route is also the quickest.
- **Open contribution.** Service teams propose rules and suppressions for their own services by pull request.

## What I need from you

- Mandatory analyst disposition on every closed alert. Every metric above depends on it.
- A pre-approved standard change type for rule-only deployments that default to shadow mode.
- Log onboarding and a passing canary added to the service go-live checklist.
