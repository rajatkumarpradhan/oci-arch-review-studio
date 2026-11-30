# oci-arch-review-studio

**Category: custom portfolio tool (OCI Well-Architected theme).** An offline review engine that scores an OCI architecture export against the five pillars of Oracle's published OCI Well-Architected Framework: Security, Reliability, Performance Efficiency, Cost Optimization and Operational Excellence. Not wired to built-in OCI services; no tenancy is ever contacted.

## Problem it solves

Before an architecture reaches production, someone has to answer "what will hurt us here?" That review is usually a senior engineer reading a diagram from memory. This tool makes the first pass mechanical: feed it a JSON export of the design (VCNs, security lists, instances, buckets, databases, budgets, alarms) and it returns 30 named checks with severities, per-pillar scores and a concrete fix for every finding.

## What it checks (30 rules)

| Pillar | Examples |
| --- | --- |
| Security | public buckets, SSH/RDP open to 0.0.0.0/0, public DB endpoints, `manage all-resources in tenancy` policies |
| Reliability | single-instance tiers, disabled DB backups, missing LB health checks, single-AD layouts |
| Performance | oversized shapes, low storage tiers on production DBs, LB shapes above 80% peak |
| Cost | missing budgets or alert rules, orphaned volumes, untagged spend, stale snapshots |
| Operations | single-compartment layouts, no NSGs, unwired alarm notifications, naming and ownership gaps |

## Quick start

```bash
python -m arch_review review examples/arch_risky.json
# exit 2, prints findings with fixes

python -m arch_review review examples/arch_clean.json --html report.html --json report.json
# exit 0, writes a standalone dark HTML report and a machine-readable JSON report
```

Exit codes: `0` no CRITICAL/HIGH findings, `2` gate failed, `3` usage or input error - so it drops straight into a CI gate.

## Interactive playground

The same rules engine ported to JavaScript runs in the browser - no install, no network calls:
<https://rajatkumarpradhan.github.io/oci-arch-review-studio/>

## What actually ran

- 34 unit tests across model, rules, report and CLI (run on every push on Python 3.10-3.12 via GitHub Actions)
- The demo exports above run in CI too: the risky one must fail the gate (exit 2), the clean one must exit 0 and produce both report formats

## Honest limits

- The export is simulated data. Nothing reads a live OCI tenancy; rule inputs are what a person could assemble from OCI CLI list calls, but this project does not make those calls.
- Scores are a heuristic (100 minus weighted findings per pillar), not an Oracle audit or certification.
- Pillar names follow Oracle's published OCI Well-Architected Framework; the 30 checks are my own reading of common failure modes, not Oracle's official checklist.
