"""Runs every rule in detections/ against sample-logs/SecurityEvent.csv and compares the
alerts with the list below. The .kql files are run exactly as written.

The engine is chDB (ClickHouse), which understands a subset of KQL. It is NOT Microsoft's
engine, so a pass here means the logic is right on this data, not that Sentinel has run it.

Usage: pip install -r tests/requirements.txt && python tests/run_rules.py
"""
import csv, json, re, sys
from pathlib import Path
from chdb import session

ROOT = Path(__file__).resolve().parent.parent
CSV = ROOT / "sample-logs" / "SecurityEvent.csv"
LOADER = ROOT / "sample-logs" / "load-sample-logs.kql"

# What each rule must return: the fields that identify an alert, then the alerts.
EXPECTED = {
    "01_brute_force": (("IpAddress", "User", "Failures"),
        [("203.0.113.5", "labadmin", 8), ("203.0.113.9", "administrator", 6)]),
    "02_password_spray": (("IpAddress", "Accounts"), [("198.51.100.7", 6)]),
    "03_success_after_failures": (("IpAddress", "User", "Failures"), [("203.0.113.5", "labadmin", 8)]),
    "04_new_admin": (("What", "DoneBy"),
        [("New account created", "WIN-LAB01\\labadmin"),
         ("Added to Administrators", "WIN-LAB01\\labadmin"),
         ("New account created", "WIN-LAB01\\deploy")]),
    "05_discovery_burst": (("SubjectUserName", "Tools"), [("labadmin", 4)]),
}

# Look-alikes and the known gap: these must not appear in the named rule's alerts.
MUST_STAY_QUIET = [
    ("01_brute_force", "svc_backup", "5 failures spread over 24 minutes"),
    ("01_brute_force", "svc_print", "local service failures with no address"),
    ("01_brute_force", "198.51.100.7", "a spray, one failure per account"),
    ("01_brute_force", "203.0.113.44", "KNOWN GAP: 6 failures in 40 seconds, split 3 + 3 by the 14:05 window edge"),
    ("02_password_spray", "203.0.113.5", "many failures, but one account"),
    ("03_success_after_failures", "jdoe", "2 typos, then the right password"),
    ("03_success_after_failures", "203.0.113.9", "brute force that never got in"),
    ("04_new_admin", "helpdesk", "added someone to Remote Desktop Users, not Administrators"),
    ("05_discovery_burst", "monitor", "whoami five times is one tool, not five"),
    ("05_discovery_burst", "asmith", "only two tools"),
    ("05_discovery_burst", "deploy", "net user /add is account creation, so two tools are left"),
]

def column_type(name):
    return {"TimeGenerated": "DateTime64(3)", "EventID": "Int32", "LogonType": "Nullable(Int32)"}.get(name, "String")

def open_lab():
    lab = session.Session()
    with CSV.open() as f:
        cols = ", ".join(f"{c} {column_type(c)}" for c in next(csv.reader(f)))
    lab.query(f"CREATE TABLE SecurityEvent ({cols}) ENGINE = Memory")
    lab.query(f"INSERT INTO SecurityEvent SELECT * FROM file('{CSV}', 'CSVWithNames', '{cols}')")
    lab.query("SET allow_experimental_kusto_dialect = 1")
    lab.query("SET dialect = 'kusto'")
    return lab

def run(lab, kql):
    return [json.loads(line) for line in str(lab.query(kql, "JSONEachRow")).splitlines() if line]

def loader_matches_csv():
    """The file you paste into Azure Data Explorer must hold the same events as the CSV."""
    body = LOADER.read_text().split("[\n", 1)[1].rsplit("\n]", 1)[0]
    value = re.compile(r'datetime\(([^)]*)\)|int\((null)\)|@?"([^"]*)"|(\d+)')
    rows = [["" if m[1] else m[0] or m[2] or m[3] for m in value.findall(line)] for line in body.split("\n")]
    with CSV.open() as f:
        return rows == list(csv.reader(f))[1:]

def main():
    lab, failed, report = open_lab(), 0, []
    total = run(lab, "SecurityEvent | count")[0]
    say = report.append
    say("# Test results\n\nWritten by `python tests/run_rules.py`. Engine: chDB (ClickHouse's KQL dialect), not Microsoft's.\n")
    say(f"Sample events loaded: {list(total.values())[0]}\n")
    same = loader_matches_csv()
    failed += not same
    say(f"`load-sample-logs.kql` holds the same events as the CSV: {'yes' if same else 'NO'}\n")
    alerts = {}
    for name, (fields, want) in EXPECTED.items():
        alerts[name] = rows = run(lab, (ROOT / "detections" / f"{name}.kql").read_text())
        ok = sorted(tuple(r[f] for f in fields) for r in rows) == sorted(want)
        failed += not ok
        say(f"## {name}: {'PASS' if ok else 'FAIL'}\n\n{len(rows)} alert(s), {len(want)} expected.\n\n```json")
        for r in sorted(rows, key=lambda r: r["TimeGenerated"]):
            r = {k: sorted(v) if isinstance(v, list) else v for k, v in r.items()}
            say(json.dumps(r))
        say("```\n")
    say("## Events that must not alert\n\n| Rule | Who | Why it stays quiet | Result |\n|---|---|---|---|")
    for rule, who, why in MUST_STAY_QUIET:
        assert who in CSV.read_text(), who
        quiet = who not in json.dumps(alerts[rule])
        failed += not quiet
        say(f"| {rule} | {who} | {why} | {'quiet' if quiet else 'ALERTED'} |")
    text = "\n".join(report) + "\n"
    (ROOT / "results" / "results.md").write_text(text)
    print(text)
    print("ALL PASS" if not failed else f"{failed} FAILED")
    return 1 if failed else 0

if __name__ == "__main__":
    sys.exit(main())
