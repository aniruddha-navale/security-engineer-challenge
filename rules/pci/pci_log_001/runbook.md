# PCI-LOG-001 runbook: Cardholder data in application logs

Placeholder for https://runbooks.example.internal/detections/PCI-LOG-001

## What fired

A log line from the service and component in the alert contained a full PAN, a masked PAN showing more than first six / last four, or a card verification code. The alert evidence is already re-masked. Never paste raw log lines into Slack or tickets.

| Severity | Meaning |
|---|---|
| Critical | Full PAN and a verification code on one line (sensitive authentication data) |
| High | Full PAN (Luhn-valid, known scheme, valid length) |
| Medium | Verification code alone, over-exposed mask, or unknown issuer in a card field |
| Low | Published test PAN outside prod: the code path leaks, no live data yet |

## Do now

1. **Stop the log statement.** Ask the owning team (channel in the alert) to remove or mask the field named in the alert. Hotfix through the normal pipeline.
2. **Purge.** Delete the affected log indices, archives and any downstream copies (SIEM, object-store exports) for the window `first_seen` to `last_seen`.
3. **Scope.** Use `distinct_cards` and the time window to size the exposure. Tell the PCI lead; they decide on notification.

## Is it a false positive?

- Read the `signals`. `iin:visa, len:16, field:ref` in a known numeric-ID field is a candidate for a suppression.
- Confirm with the owning team that the field never carries card data.
- Propose a suppression by pull request to `suppressions.yml`: field-scoped, with a reason, owner, ticket and expiry. Never suppress in the SIEM console.
- Close the alert with a disposition (true positive, benign, false positive). The metrics depend on it.

## Escalation

PCI lead and security on-call for Critical. Owning team lead for anything not fixed within one working day.
