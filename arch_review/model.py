"""Load and validate an OCI architecture export (JSON).

The export is an offline inventory, the shape a person could assemble from
OCI CLI list calls or a console review. Nothing here talks to a tenancy.
"""
import json

REQUIRED_SECTIONS = ["metadata", "network", "compute", "storage", "database", "governance"]


class ModelError(Exception):
    pass


def load_architecture(path):
    with open(path) as fh:
        try:
            data = json.load(fh)
        except json.JSONDecodeError as exc:
            raise ModelError("invalid JSON: %s" % exc)
    if not isinstance(data, dict):
        raise ModelError("top level must be a JSON object")
    missing = [s for s in REQUIRED_SECTIONS if s not in data]
    if missing:
        raise ModelError("missing sections: %s" % ", ".join(missing))
    return data


def resources(arch):
    """Flatten every resource into (kind, dict) pairs for the rules engine."""
    net = arch["network"]
    out = []
    for vcn in net.get("vcns", []):
        out.append(("vcn", vcn))
        for sl in vcn.get("security_lists", []):
            out.append(("security_list", sl))
        for nsg in vcn.get("nsgs", []):
            out.append(("nsg", nsg))
    for inst in arch["compute"].get("instances", []):
        out.append(("instance", inst))
    for vol in arch["storage"].get("block_volumes", []):
        out.append(("block_volume", vol))
    for bkt in arch["storage"].get("buckets", []):
        out.append(("bucket", bkt))
    for snap in arch["storage"].get("snapshots", []):
        out.append(("snapshot", snap))
    for db in arch["database"].get("db_systems", []):
        out.append(("db_system", db))
    for lb in arch["network"].get("load_balancers", []):
        out.append(("load_balancer", lb))
    for pol in arch["governance"].get("iam_policies", []):
        out.append(("iam_policy", pol))
    for bud in arch["governance"].get("budgets", []):
        out.append(("budget", bud))
    for alm in arch["governance"].get("alarms", []):
        out.append(("alarm", alm))
    for topic in arch["governance"].get("notification_topics", []):
        out.append(("notification_topic", topic))
    return out
