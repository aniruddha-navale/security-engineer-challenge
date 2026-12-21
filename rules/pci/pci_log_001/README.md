# PCI-LOG-001: Cardholder data in application logs

Security Engineer Challenge | Detection as Code. Task 1.

The rule flags any log line that holds a PAN beyond first-six / last-four, a masked PAN that shows too much, or a card verification code. It then produces one deduplicated, redacted, routed alert per leaking code path.

## Files in this folder

| File | What it holds | Who reviews a change |
|---|---|---|
| `rule.py` | Only this rule's logic: regexes, the three judges (PAN, mask, CVV), alert severity | Detection engineering |
| `rule.yml` | Metadata: severity, owner, ATT&CK and PCI DSS mapping, runbook, routing profile, response steps | Detection engineering |
| `suppressions.yml` | The allowlist: field-scoped, owned, ticketed, expiring | Detection engineering + owning team |
| `runbook.md` | What the responder does | Security on-call |
| `cli.py`, `__main__.py` | `python -m rules.pci.pci_log_001 ...` | |
| `tests/` | True-positive and false-positive fixtures, redaction, routing, allowlist scope | |

Shared building blocks (Luhn, the IIN table, redaction, dedup, routing, the `detect()` step) come from `detectlib/`.

## Run it

From the repo root:

```bash
pytest rules/pci/pci_log_001                                            # this rule's tests
python -m rules.pci.pci_log_001 rules/pci/pci_log_001/tests/fixtures/app.log --explain
PAN_FINGERPRINT_KEY=demo python -m rules.pci.pci_log_001 rules/pci/pci_log_001/tests/fixtures/app.log \
    --service checkout-svc --mode active --slack
```

`--explain` on the sample log:

```text
line 4: pan                   987654******5432     luhn
line 5: pan                   411111******1111     FIRED
line 5: cvv                   ***                  FIRED
line 6: pan                   550000******5559     FIRED
```

Lines 1 to 3 (order ID, first6/last4 token, phone) never become candidates. Line 4, the 16-digit settlement reference, is a candidate and fails Luhn. Line 5 is Critical (PAN plus CVC). Line 6 is High.

## How it decides

Each layer removes a class of false positives. The cheap, general layers run first, and every suppressed candidate records which layer stopped it.

| # | Layer | What it removes |
|---|---|---|
| 1 | Token shape: 13 to 19 digits standing alone, or card-style groups (`4-4-4-4`, `4-6-5`) | Order IDs, phone numbers, timestamps, hex digests, UUIDs, float mantissas, `+E.164` numbers, 20+ digit IDs |
| 2 | Luhn check | 90% of random numbers, including the sample's `ref=9876543298765432` |
| 3 | Card-scheme IIN range and length | Epoch milli/micro/nanoseconds, compact timestamps, IDs outside any scheme's range |
| 4 | Field-scoped allowlist, as code | Known numeric fields (settlement refs, trace IDs, phone fields) |
| 5 | Severity drives routing | Uncertain matches become tickets or digests, not pages |
| 6 | Dedup by code path | One alert per leaking log statement, with counts |

## Precision vs. recall

**The costs are asymmetric, so the two halves of the rule are tuned differently.** A missed PAN is a PCI DSS finding and widens breach scope. A false alert costs minutes, but a noisy rule gets muted and then misses everything. So the matcher leans towards recall, and precision comes from routing and grouping, not from dropping matches.

**Luhn alone is not enough.** I measured 200,000 random numeric IDs per length:

| Random ID length | Pass Luhn | Still fire after Luhn + IIN + length |
|---|---|---|
| 13 digits | 10.0% | 1.1% |
| 16 digits | 9.9% | 3.0% |
| 19 digits | 10.0% | 1.9% |

A service that logs one random 16-digit ID per request would still fire on 3% of lines. That residue is what layers 4 to 6 are for: a suppression scoped to that field, found during shadow mode, and grouping so the rest is one alert.

**Where I chose recall:**

- Published test PANs are never allowlisted. In prod they prove the code path logs card numbers. Outside prod they alert at Low as an early warning.
- A PAN that is not a known test number stays High outside prod, because it may be live data in pre-production.
- A card-labelled field (`pan`, `card_number`) overrides the IIN table: Luhn-valid there fires at Medium even for an unknown issuer.
- An expired suppression stops applying, so the rule gets louder, never blind.

**Where I chose precision (accepted misses):**

- A PAN glued to letters or inside a longer digit run (`blob=0000<pan>0000`). Sliding windows over long numbers would bring back the 10% Luhn noise.
- Separators other than space or hyphen, and PANs split across fields or lines.
- Encoded values (base64, URL-encoded, escaped JSON).
- 12-digit Maestro numbers, and the few card ranges that do not use Luhn.
- A 13 to 15 digit PAN logged in a `phone` field (SUP-003, bounded to E.164 length).

**Threat model.** This rule catches accidental logging by our own code. Someone deliberately exfiltrating card data through logs would encode it, and that belongs to egress and DLP controls.

## False-positive handling as code

`suppressions.yml` is the whole allowlist: field-scoped, owned, ticketed, expiring, and pinned by tests. It is validated when the rule loads (`detectlib/suppressions.py`), and card-labelled fields are rejected. Structural reasons win over the allowlist, so an entry's hit count only includes values that would otherwise have alerted. Details are in `ANSWERS.md` at the repo root.

## What I would add next

- Magnetic-stripe track data (`;<pan>=<yymm>...?`) as a fourth finding kind, Critical on its own.
- A length-based confidence step: 17 to 19 digit matches outside card-labelled fields go to Medium.
- Overlapping search for grouped numbers, if shadow data shows PANs next to other 4-digit groups.

