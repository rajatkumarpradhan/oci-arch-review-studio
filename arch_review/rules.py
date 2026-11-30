"""OCI Well-Architected review rules (offline simulation).

Pillars follow Oracle's published OCI Well-Architected Framework:
Security, Reliability, Performance Efficiency, Cost Optimization,
Operational Excellence. Every rule reads only the supplied export.
"""

PILLARS = ["Security", "Reliability", "Performance", "Cost", "Operations"]

SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
SEV_WEIGHT = {"CRITICAL": 25, "HIGH": 12, "MEDIUM": 6, "LOW": 3}

OPEN_V4 = "0.0.0.0/0"


class Finding:
    def __init__(self, rule, pillar, severity, resource, message, fix):
        self.rule = rule
        self.pillar = pillar
        self.severity = severity
        self.resource = resource
        self.message = message
        self.fix = fix

    def line(self):
        return "[%-8s] %-9s %-13s %s | %s" % (
            self.severity, self.pillar, self.rule, self.resource, self.message)


def _open_ingress(sl, port):
    for rule in sl.get("ingress", []):
        if rule.get("source") == OPEN_V4 and port in rule.get("ports", []):
            return True
    return False


def review(arch):
    """Run all checks, return (findings sorted by severity, pillar scores)."""
    from .model import resources
    items = resources(arch)
    by_kind = {}
    for kind, obj in items:
        by_kind.setdefault(kind, []).append(obj)
    F = []
    meta = arch.get("metadata", {})
    gov = arch.get("governance", {})

    def add(rule, pillar, sev, res, msg, fix):
        F.append(Finding(rule, pillar, sev, res, msg, fix))

    # ---------------- Security ----------------
    for b in by_kind.get("bucket", []):
        if b.get("public"):
            add("WAR-S001", "Security", "CRITICAL", b["name"],
                "object storage bucket is public",
                "make the bucket private; use pre-authenticated requests for sharing")
        if not b.get("encryption", "oracle-managed") :
            pass  # oracle-managed is acceptable; no finding
    for sl in by_kind.get("security_list", []):
        if _open_ingress(sl, 22):
            add("WAR-S002", "Security", "CRITICAL", sl["name"],
                "SSH (22) open to 0.0.0.0/0",
                "restrict to a bastion NSG or known admin CIDRs")
        if _open_ingress(sl, 3389):
            add("WAR-S003", "Security", "CRITICAL", sl["name"],
                "RDP (3389) open to 0.0.0.0/0",
                "restrict to a bastion NSG or known admin CIDRs")
    for db in by_kind.get("db_system", []):
        if db.get("public_endpoint"):
            add("WAR-S004", "Security", "HIGH", db["name"],
                "database has a public endpoint",
                "move the DB to a private subnet behind a load balancer or bastion")
    for inst in by_kind.get("instance", []):
        if inst.get("public_ip") and inst.get("subnet_tier") == "private":
            add("WAR-S006", "Security", "HIGH", inst["name"],
                "instance in a private-tier subnet carries a public IP",
                "drop the public IP or move the instance to a public-tier subnet")
    for pol in by_kind.get("iam_policy", []):
        for stmt in pol.get("statements", []):
            low = stmt.lower()
            if "manage all-resources" in low and "tenancy" in low:
                add("WAR-S007", "Security", "CRITICAL", pol["name"],
                    "policy grants manage all-resources in tenancy",
                    "scope policies to the compartment and resource-family needed")

    # ---------------- Reliability ----------------
    for tier in arch["compute"].get("tiers", []):
        if tier.get("instance_count", 1) < 2:
            add("WAR-R001", "Reliability", "HIGH", tier["name"],
                "tier runs a single instance (no redundancy)",
                "run at least two instances across fault domains behind a load balancer")
    for db in by_kind.get("db_system", []):
        if not db.get("backup_enabled", False):
            add("WAR-R002", "Reliability", "HIGH", db["name"],
                "database backups are disabled",
                "enable automatic backups with a retention window that matches the RPO")
    for inst in by_kind.get("instance", []):
        if not inst.get("boot_volume_backup", True):
            add("WAR-R003", "Reliability", "MEDIUM", inst["name"],
                "no boot volume backup policy",
                "assign a backup policy to the boot volume")
    for lb in by_kind.get("load_balancer", []):
        if not lb.get("health_check", {}).get("enabled", False):
            add("WAR-R004", "Reliability", "HIGH", lb["name"],
                "load balancer health checks are disabled",
                "enable health checks so unhealthy backends stop receiving traffic")
    ads = {inst.get("availability_domain") for inst in by_kind.get("instance", [])}
    ads.discard(None)
    if by_kind.get("instance") and len(ads) == 1:
        add("WAR-R005", "Reliability", "MEDIUM", "compute",
            "all instances sit in a single availability domain",
            "spread instances across ADs (or use regional subnets with fault domains)")
    crit = [t for t in arch["compute"].get("tiers", []) if t.get("critical")]
    if crit and not by_kind.get("alarm"):
        add("WAR-R006", "Reliability", "MEDIUM", "monitoring",
            "critical tier present but no monitoring alarms defined",
            "create metric alarms for the critical tier's health indicators")

    # ---------------- Performance ----------------
    for inst in by_kind.get("instance", []):
        util = inst.get("avg_cpu_utilization")
        if util is not None and util < 15:
            add("WAR-P001", "Performance", "MEDIUM", inst["name"],
                "average CPU %.0f%% suggests an oversized shape" % util,
                "downsize the shape or consolidate workloads")
    for db in by_kind.get("db_system", []):
        if db.get("storage_performance") == "low" and db.get("environment") == "production":
            add("WAR-P002", "Performance", "MEDIUM", db["name"],
                "production database on the low storage performance tier",
                "move production data volumes to a balanced or high-performance tier")
    for lb in by_kind.get("load_balancer", []):
        shape = lb.get("shape_mbps")
        peak = lb.get("peak_mbps")
        if shape and peak and peak > 0.8 * shape:
            add("WAR-P003", "Performance", "LOW", lb["name"],
                "peak traffic %.0f Mbps is above 80%% of the %.0f Mbps shape" % (peak, shape),
                "raise the load balancer shape or enable flexible shapes")
    for tier in arch["compute"].get("tiers", []):
        if tier.get("variable_load") and not tier.get("autoscaling"):
            add("WAR-P004", "Performance", "LOW", tier["name"],
                "variable-load tier without autoscaling",
                "add an autoscaling configuration tied to CPU or request metrics")
    for db in by_kind.get("db_system", []):
        mem = db.get("memory_gb")
        if mem is not None and mem < 32:
            add("WAR-P006", "Performance", "MEDIUM", db["name"],
                "database shape has under 32 GB memory",
                "size DB shapes so the working set fits in memory")

    # ---------------- Cost ----------------
    budgets = by_kind.get("budget", [])
    if not budgets:
        add("WAR-C001", "Cost", "HIGH", "governance",
            "no budget defined for the tenancy scope",
            "create a budget per compartment with an alert threshold")
    for b in budgets:
        if not b.get("alert_rule", False):
            add("WAR-C002", "Cost", "MEDIUM", b["name"],
                "budget has no alert rule",
                "add an alert rule so overspend notifies the owner before month-end")
    for inst in by_kind.get("instance", []):
        if inst.get("state") == "stopped" and inst.get("attached_volumes", 0) > 0:
            add("WAR-C003", "Cost", "LOW", inst["name"],
                "stopped instance still pays for attached volumes",
                "back up and terminate, or detach and archive the volumes")
    untagged = [n for k, o in items if not o.get("tags") for n in [o.get("name", k)]]
    if untagged:
        add("WAR-C004", "Cost", "MEDIUM", "%d resources" % len(untagged),
            "resources without cost-tracking tags",
            "apply cost-center tags so spending can be attributed")
    for vol in by_kind.get("block_volume", []):
        if not vol.get("attached", True):
            add("WAR-C005", "Cost", "MEDIUM", vol["name"],
                "unattached block volume still billed",
                "snapshot then delete, or reattach if it is genuinely spare")
    for snap in by_kind.get("snapshot", []):
        if snap.get("age_days", 0) > 90:
            add("WAR-C006", "Cost", "LOW", snap["name"],
                "snapshot older than 90 days",
                "review retention; archive or delete snapshots past their recovery value")

    # ---------------- Operations ----------------
    comps = meta.get("compartments", [])
    if len(comps) <= 1:
        add("WAR-O002", "Operations", "HIGH", "tenancy",
            "everything lives in a single compartment",
            "separate compartments per environment and team for access control and quotas")
    if by_kind.get("security_list") and not by_kind.get("nsg"):
        add("WAR-O003", "Operations", "LOW", "network",
            "only security lists in use; no NSGs",
            "use network security groups for resource-level rules that travel with the VNIC")
    if by_kind.get("alarm") and not by_kind.get("notification_topic"):
        add("WAR-O004", "Operations", "MEDIUM", "monitoring",
            "alarms defined but no notification topic",
            "wire alarms to a notification topic so pages reach a person")
    bad_names = [o.get("name", "") for k, o in items
                 if o.get("name") and not o["name"].startswith(("prd-", "dev-", "stg-"))]
    if bad_names:
        add("WAR-O005", "Operations", "LOW", "%d resources" % len(bad_names),
            "names without an environment prefix (prd-/dev-/stg-)",
            "adopt a naming convention so resources are searchable and bills are readable")
    if not meta.get("owner"):
        add("WAR-O006", "Operations", "LOW", "metadata",
            "architecture export records no owner",
            "record an owner and review date on every architecture")

    # ---- scores: 100 minus weighted findings per pillar, floored at 0 ----
    scores = {p: 100 for p in PILLARS}
    for f in F:
        scores[f.pillar] = max(0, scores[f.pillar] - SEV_WEIGHT.get(f.severity, 5))
    order = lambda f: (SEV_ORDER.get(f.severity, 9), PILLARS.index(f.pillar), f.rule)
    return sorted(F, key=order), scores
