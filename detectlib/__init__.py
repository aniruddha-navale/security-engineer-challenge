"""detectlib - the shared detection library.

Everything a detection needs that is NOT specific to one rule lives here, so it
is written, reviewed and tested once and every rule reuses it:

    severity.py      Severity scale (Critical/High/Medium/Low) and rule Mode (shadow/active)
    config.py        Loading YAML config from the repo
    events.py        LogEvent: one parsed log line, plus key=value field lookup
    findings.py      Finding: one candidate and its verdict (fired or suppressed_by)
    metadata.py      RuleMetadata: loads and validates a rule's rule.yml
    suppressions.py  Suppression: loads, validates and expiry-checks a suppressions.yml
    cards/           Card knowledge: Luhn, scheme IIN table, test PANs, PCI masking
    alerting/        Alert output: redaction, dedup/grouping, routing, Slack rendering

A rule folder under rules/ only contains what is special about that rule.
"""
