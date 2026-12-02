"""Entry point for the whole pipeline.

    python -m honeycomb run                              (steps listed, none run)
    python -m honeycomb run --input LOG.jsonl --db X.db  (steps 3-8 on real data)
    python -m honeycomb verify 203.0.113.45              (is this IP really blocked?)
    python -m honeycomb approve 203.0.113.45 --by NAME --reason "TEXT" --db X.db
    python -m honeycomb export-iocs --db X.db --output iocs.csv
    python -m honeycomb report 203.0.113.45 --db X.db [--output report.md]
"""
import argparse
import os

# Pipeline steps 3-10 from the project plan (steps 1-2 run on the server).
STEPS = [
    "normalize",
    "extract_iocs",
    "enrich",
    "behavior",
    "correlate",
    "score",
    "decide",
    "report",
]


def _duration(seconds):
    days, rest = divmod(int(seconds), 86400)
    return f"{days}d {rest // 3600}h"


def _verify(args) -> int:
    from honeycomb.src.blocking import BlockingError, verify_ip

    if not args.ip:
        print("verify needs an IP:  python -m honeycomb verify <IP>")
        return 2
    try:
        result = verify_ip(args.ip, host=args.host, key=args.key,
                           user=args.user, port=args.port)
    except (ValueError, BlockingError) as exc:
        print(f"ERROR: {exc}")
        return 2
    if not result["blocked"]:
        print(f"{result['ip']}  NOT BLOCKED")
        return 1
    print(f"{result['ip']}  BLOCKED  packets={result['packets']} "
          f"bytes={result['bytes']}  expires in {_duration(result['expires_in'])}")
    return 0


def _approve(args) -> int:
    from honeycomb.src.decisions import ApproveRefused, approve
    if not args.ip:
        print('approve needs an IP:  python -m honeycomb approve <IP> --by NAME --reason "TEXT"')
        return 2
    try:
        d = approve(args.db, args.ip, args.by, args.reason, enrich=not args.no_enrich,
                    host=args.host, key=args.key, user=args.user, port=args.port)
    except ApproveRefused as exc:
        print(exc)
        return 1
    print(f"APPROVED {d['ip']}  score={d['score']}  by={d['approved_by']}  "
          f"decision={d['decision_id']}")
    print(f"  reason: {d['reason']}")
    print(f"  block:  {d['block_result']}")
    return 0 if d["block_result"] == "blocked" else 1


def _report(args) -> int:
    from honeycomb.src.report import build_report
    if not args.ip:
        print("report needs an IP:  python -m honeycomb report <IP> --db X.db")
        return 2
    try:
        text = build_report(args.db, args.ip, enrich=not args.no_enrich)
    except KeyError as exc:
        print(f"ERROR: {exc.args[0]}")
        return 1
    if args.output:
        from pathlib import Path
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"Report for {args.ip} written to {args.output}")
    else:
        print(text)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="honeycomb")
    parser.add_argument("command", choices=["run", "verify", "approve", "export-iocs", "report"],
                        help="run the pipeline, verify/approve a block, export IOCs, or write an incident report")
    parser.add_argument("ip", nargs="?", help="IP for verify, approve or report")
    parser.add_argument("--by", help="approver's name (approve only, required)")
    parser.add_argument("--reason", help="why the block is approved (approve only, required)")
    parser.add_argument("--input", help="Cowrie JSON-lines log file to process")
    parser.add_argument("--db", default="data/honeycomb.db",
                        help="SQLite database path (default: data/honeycomb.db)")
    parser.add_argument("--no-enrich", action="store_true",
                        help="skip AbuseIPDB / VirusTotal lookups")
    parser.add_argument("--host", default="127.0.0.1",
                        help="blocking host for verify (default: 127.0.0.1)")
    parser.add_argument("--user", default="honeycomb-blocker",
                        help="restricted ssh user for verify")
    parser.add_argument("--key", default=os.path.expanduser("~/.ssh/honeycomb_blocker"),
                        help="restricted ssh private key for verify")
    parser.add_argument("--port", type=int, default=22,
                        help="ssh port of the blocking host for verify")
    parser.add_argument("--output", help="output path (export-iocs: CSV, required; report: Markdown, optional)")
    args = parser.parse_args()

    if args.command == "verify":
        return _verify(args)
    if args.command == "approve":
        return _approve(args)
    if args.command == "report":
        return _report(args)
    if args.command == "export-iocs":
        if not args.output:
            parser.error("export-iocs requires --output")
        from honeycomb.src.analysis.ioc_export import export_iocs_csv
        count = export_iocs_csv(args.db, args.output)
        print(f"Exported {count} IOCs to {args.output}")
        return 0

    if not args.input:
        for number, step in enumerate(STEPS, start=3):
            print(f"[{number}] {step}: not implemented yet")
        return 0

    from pathlib import Path

    from honeycomb.src.pipeline import run_pipeline

    Path(args.db).parent.mkdir(parents=True, exist_ok=True)
    run_pipeline(args.input, args.db, enrich=not args.no_enrich)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
