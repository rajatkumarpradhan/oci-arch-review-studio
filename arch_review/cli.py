"""Command line entry point: python -m arch_review <command> ..."""
import sys

from .model import load_architecture, ModelError
from .rules import review
from .report import text_report, html_report, json_report

USAGE = ("usage: python -m arch_review review ARCH_JSON [--html OUT.html] [--json OUT.json]\n"
         "       python -m arch_review demo\n"
         "exit codes: 0 = no CRITICAL/HIGH findings, 2 = gate failed, 3 = usage/model error")


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        print(USAGE)
        return 3 if not argv else 0
    cmd = argv[0]
    if cmd == "demo":
        import os
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        risky = os.path.join(here, "examples", "arch_risky.json")
        return main(["review", risky])
    if cmd != "review" or len(argv) < 2:
        print(USAGE)
        return 3
    path = argv[1]
    html_out = json_out = None
    rest = argv[2:]
    while rest:
        flag, rest = rest[0], rest[1:]
        if flag == "--html" and rest:
            html_out, rest = rest[0], rest[1:]
        elif flag == "--json" and rest:
            json_out, rest = rest[0], rest[1:]
        else:
            print(USAGE)
            return 3
    try:
        arch = load_architecture(path)
    except (ModelError, OSError) as exc:
        print("error: %s" % exc)
        return 3
    findings, scores = review(arch)
    name = arch["metadata"].get("name", path)
    print(text_report(name, findings, scores))
    if html_out:
        with open(html_out, "w") as fh:
            fh.write(html_report(name, findings, scores))
        print("\nHTML report written to %s" % html_out)
    if json_out:
        with open(json_out, "w") as fh:
            fh.write(json_report(name, findings, scores))
        print("JSON report written to %s" % json_out)
    return 2 if any(f.severity in ("CRITICAL", "HIGH") for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
