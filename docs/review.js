/* oci-arch-review-studio - browser port of arch_review/rules.py + model.py.
 * Same rule IDs and pillar scoring, no network calls.
 * UMD: exposes ArchReview in the browser, module.exports under Node. */
(function (root, factory) {
  if (typeof module === "object" && module.exports) { module.exports = factory(); }
  else { root.ArchReview = factory(); }
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  var PILLARS = ["Security", "Reliability", "Performance", "Cost", "Operations"];
  var SEV_ORDER = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  var SEV_WEIGHT = { CRITICAL: 25, HIGH: 12, MEDIUM: 6, LOW: 3 };
  var OPEN_V4 = "0.0.0.0/0";

  function resources(arch) {
    var out = [];
    var net = arch.network || {};
    (net.vcns || []).forEach(function (v) {
      out.push(["vcn", v]);
      (v.security_lists || []).forEach(function (sl) { out.push(["security_list", sl]); });
      (v.nsgs || []).forEach(function (n) { out.push(["nsg", n]); });
    });
    (net.load_balancers || []).forEach(function (o) { out.push(["load_balancer", o]); });
    ((arch.compute || {}).instances || []).forEach(function (o) { out.push(["instance", o]); });
    var st = arch.storage || {};
    (st.block_volumes || []).forEach(function (o) { out.push(["block_volume", o]); });
    (st.buckets || []).forEach(function (o) { out.push(["bucket", o]); });
    (st.snapshots || []).forEach(function (o) { out.push(["snapshot", o]); });
    ((arch.database || {}).db_systems || []).forEach(function (o) { out.push(["db_system", o]); });
    var g = arch.governance || {};
    (g.iam_policies || []).forEach(function (o) { out.push(["iam_policy", o]); });
    (g.budgets || []).forEach(function (o) { out.push(["budget", o]); });
    (g.alarms || []).forEach(function (o) { out.push(["alarm", o]); });
    (g.notification_topics || []).forEach(function (o) { out.push(["notification_topic", o]); });
    return out;
  }

  function openIngress(sl, port) {
    return (sl.ingress || []).some(function (r) {
      return r.source === OPEN_V4 && (r.ports || []).indexOf(port) !== -1;
    });
  }

  function review(arch) {
    var items = resources(arch);
    var byKind = {};
    items.forEach(function (pair) {
      (byKind[pair[0]] = byKind[pair[0]] || []).push(pair[1]);
    });
    var F = [];
    var meta = arch.metadata || {};
    function add(rule, pillar, sev, res, msg, fix) {
      F.push({ rule: rule, pillar: pillar, severity: sev, resource: res, message: msg, fix: fix });
    }
    var k = function (kind) { return byKind[kind] || []; };

    k("bucket").forEach(function (b) {
      if (b.public) add("WAR-S001", "Security", "CRITICAL", b.name, "object storage bucket is public",
        "make the bucket private; use pre-authenticated requests for sharing");
    });
    k("security_list").forEach(function (sl) {
      if (openIngress(sl, 22)) add("WAR-S002", "Security", "CRITICAL", sl.name, "SSH (22) open to 0.0.0.0/0",
        "restrict to a bastion NSG or known admin CIDRs");
      if (openIngress(sl, 3389)) add("WAR-S003", "Security", "CRITICAL", sl.name, "RDP (3389) open to 0.0.0.0/0",
        "restrict to a bastion NSG or known admin CIDRs");
    });
    k("db_system").forEach(function (db) {
      if (db.public_endpoint) add("WAR-S004", "Security", "HIGH", db.name, "database has a public endpoint",
        "move the DB to a private subnet behind a load balancer or bastion");
    });
    k("instance").forEach(function (inst) {
      if (inst.public_ip && inst.subnet_tier === "private") add("WAR-S006", "Security", "HIGH", inst.name,
        "instance in a private-tier subnet carries a public IP",
        "drop the public IP or move the instance to a public-tier subnet");
    });
    k("iam_policy").forEach(function (pol) {
      (pol.statements || []).forEach(function (stmt) {
        var low = stmt.toLowerCase();
        if (low.indexOf("manage all-resources") !== -1 && low.indexOf("tenancy") !== -1)
          add("WAR-S007", "Security", "CRITICAL", pol.name, "policy grants manage all-resources in tenancy",
            "scope policies to the compartment and resource-family needed");
      });
    });

    ((arch.compute || {}).tiers || []).forEach(function (t) {
      if ((t.instance_count || 1) < 2) add("WAR-R001", "Reliability", "HIGH", t.name,
        "tier runs a single instance (no redundancy)",
        "run at least two instances across fault domains behind a load balancer");
      if (t.variable_load && !t.autoscaling) add("WAR-P004", "Performance", "LOW", t.name,
        "variable-load tier without autoscaling",
        "add an autoscaling configuration tied to CPU or request metrics");
    });
    k("db_system").forEach(function (db) {
      if (!db.backup_enabled) add("WAR-R002", "Reliability", "HIGH", db.name, "database backups are disabled",
        "enable automatic backups with a retention window that matches the RPO");
      if (db.storage_performance === "low" && db.environment === "production")
        add("WAR-P002", "Performance", "MEDIUM", db.name, "production database on the low storage performance tier",
          "move production data volumes to a balanced or high-performance tier");
      if (db.memory_gb !== undefined && db.memory_gb < 32) add("WAR-P006", "Performance", "MEDIUM", db.name,
        "database shape has under 32 GB memory", "size DB shapes so the working set fits in memory");
    });
    k("instance").forEach(function (inst) {
      if (!inst.boot_volume_backup) add("WAR-R003", "Reliability", "MEDIUM", inst.name,
        "no boot volume backup policy", "assign a backup policy to the boot volume");
      if (inst.avg_cpu_utilization !== undefined && inst.avg_cpu_utilization !== null && inst.avg_cpu_utilization < 15)
        add("WAR-P001", "Performance", "MEDIUM", inst.name,
          "average CPU " + inst.avg_cpu_utilization + "% suggests an oversized shape",
          "downsize the shape or consolidate workloads");
      if (inst.state === "stopped" && (inst.attached_volumes || 0) > 0) add("WAR-C003", "Cost", "LOW", inst.name,
        "stopped instance still pays for attached volumes", "back up and terminate, or detach and archive the volumes");
    });
    k("load_balancer").forEach(function (lb) {
      if (!(lb.health_check && lb.health_check.enabled)) add("WAR-R004", "Reliability", "HIGH", lb.name,
        "load balancer health checks are disabled", "enable health checks so unhealthy backends stop receiving traffic");
      if (lb.shape_mbps && lb.peak_mbps && lb.peak_mbps > 0.8 * lb.shape_mbps)
        add("WAR-P003", "Performance", "LOW", lb.name,
          "peak traffic " + lb.peak_mbps + " Mbps is above 80% of the " + lb.shape_mbps + " Mbps shape",
          "raise the load balancer shape or enable flexible shapes");
    });
    var ads = {};
    k("instance").forEach(function (inst) { if (inst.availability_domain) ads[inst.availability_domain] = 1; });
    if (k("instance").length && Object.keys(ads).length === 1)
      add("WAR-R005", "Reliability", "MEDIUM", "compute", "all instances sit in a single availability domain",
        "spread instances across ADs (or use regional subnets with fault domains)");
    var crit = ((arch.compute || {}).tiers || []).filter(function (t) { return t.critical; });
    if (crit.length && !k("alarm").length)
      add("WAR-R006", "Reliability", "MEDIUM", "monitoring", "critical tier present but no monitoring alarms defined",
        "create metric alarms for the critical tier's health indicators");

    var budgets = k("budget");
    if (!budgets.length) add("WAR-C001", "Cost", "HIGH", "governance", "no budget defined for the tenancy scope",
      "create a budget per compartment with an alert threshold");
    budgets.forEach(function (b) {
      if (!b.alert_rule) add("WAR-C002", "Cost", "MEDIUM", b.name, "budget has no alert rule",
        "add an alert rule so overspend notifies the owner before month-end");
    });
    var untagged = items.filter(function (pair) { return !pair[1].tags; });
    if (untagged.length) add("WAR-C004", "Cost", "MEDIUM", untagged.length + " resources",
      "resources without cost-tracking tags", "apply cost-center tags so spending can be attributed");
    k("block_volume").forEach(function (vol) {
      if (!vol.attached) add("WAR-C005", "Cost", "MEDIUM", vol.name, "unattached block volume still billed",
        "snapshot then delete, or reattach if it is genuinely spare");
    });
    k("snapshot").forEach(function (snap) {
      if ((snap.age_days || 0) > 90) add("WAR-C006", "Cost", "LOW", snap.name, "snapshot older than 90 days",
        "review retention; archive or delete snapshots past their recovery value");
    });

    if ((meta.compartments || []).length <= 1) add("WAR-O002", "Operations", "HIGH", "tenancy",
      "everything lives in a single compartment",
      "separate compartments per environment and team for access control and quotas");
    if (k("security_list").length && !k("nsg").length) add("WAR-O003", "Operations", "LOW", "network",
      "only security lists in use; no NSGs", "use network security groups for resource-level rules that travel with the VNIC");
    if (k("alarm").length && !k("notification_topic").length) add("WAR-O004", "Operations", "MEDIUM", "monitoring",
      "alarms defined but no notification topic", "wire alarms to a notification topic so pages reach a person");
    var badNames = items.filter(function (pair) {
      var n = pair[1].name;
      return n && !/^(prd|dev|stg)-/.test(n);
    });
    if (badNames.length) add("WAR-O005", "Operations", "LOW", badNames.length + " resources",
      "names without an environment prefix (prd-/dev-/stg-)",
      "adopt a naming convention so resources are searchable and bills are readable");
    if (!meta.owner) add("WAR-O006", "Operations", "LOW", "metadata", "architecture export records no owner",
      "record an owner and review date on every architecture");

    var scores = {};
    PILLARS.forEach(function (p) { scores[p] = 100; });
    F.forEach(function (f) { scores[f.pillar] = Math.max(0, scores[f.pillar] - (SEV_WEIGHT[f.severity] || 5)); });
    F.sort(function (a, b) {
      return (SEV_ORDER[a.severity] - SEV_ORDER[b.severity]) ||
        (PILLARS.indexOf(a.pillar) - PILLARS.indexOf(b.pillar)) ||
        (a.rule < b.rule ? -1 : 1);
    });
    return { findings: F, scores: scores };
  }

  return { review: review, PILLARS: PILLARS };
});
