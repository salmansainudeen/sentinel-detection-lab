# sentinel-detection-lab

Five threat detections for **Microsoft Sentinel**, written in **KQL** and mapped to **MITRE ATT&CK**. The repo includes sample Windows logs that set each one off, and look-alike activity that must not.

It's the Sentinel side of my Wazuh lab, [detection-lab](https://github.com/salmansainudeen/detection-lab).

## Detections

| # | Detection | Events | ATT&CK | Wazuh twin |
|---|---|---|---|---|
| 1 | [Brute force](detections/01_brute_force.kql): 5+ failures on one account from one address in 5 min | 4625 | T1110.001 | 100101 |
| 2 | [Password spray](detections/02_password_spray.kql): one address fails on 5+ accounts in 10 min | 4625 | T1110.003 | 100102 |
| 3 | [Success after failures](detections/03_success_after_failures.kql): 5+ failures, then a good logon | 4625, 4624 | T1110 | none yet |
| 4 | [New admin](detections/04_new_admin.kql): account created, or added to Administrators | 4720, 4732 | T1136.001, T1098 | 100103, 100104 |
| 5 | [Discovery burst](detections/05_discovery_burst.kql): 3+ different look-around tools in 10 min | 4688 | T1033, T1087, T1082 | 100106 |

## What has been tested, and what hasn't

| Check | Status |
|---|---|
| Grammar, column names and types, with Microsoft's own KQL parser | Passed, 25 Dec 2026 |
| Rules run on 63 made-up events ([results](results/results.md)) | Passed, 25 Dec 2026: every rule caught what it should, and none of the 10 false-alarm checks went off |
| Rules run on Microsoft's own engine (Azure Data Explorer) | Not yet |
| Rules running in a live Sentinel workspace on real logs | **Not yet.** Steps in [LIVE-SETUP.md](LIVE-SETUP.md) |

The sample run used [chDB](https://github.com/chdb-io/chdb), an open-source engine that understands part of KQL. It isn't Microsoft's engine. No alert here came from a live Sentinel workspace.

## What the sample logs contain

One made-up day on a machine called WIN-LAB01. No real people, machines or addresses.

- **Attack 1:** 8 failed logons, a good one, discovery commands, then a new admin account. Rules 1, 3, 4 and 5 each catch their part.
- **Attack 2:** one address tries six accounts once each.
- **Attack 3:** a brute force that never gets in.
- **Look-alikes:** a user's typos, a backup job with an old password, a monitoring tool that runs `whoami`, a deploy script, a helpdesk change.

## What these rules miss

- **Bursts across a window edge.** The sample logs include 6 failures in 40 seconds that rule 1 misses, because the 5-minute boxes split them 3 and 3. The fix is to count over overlapping searches instead of fixed boxes.
- **Slow or spread-out guessing**, below the limits or from many addresses.
- **Real admin work.** Rule 4 also flags a normal new account (the deploy script's), and it's the analyst who decides. Rule 5 is low severity for the same reason.
- **Renamed tools.** Rule 5 goes by program name.

## Lessons carried over from Wazuh

Running the Wazuh rules on 21 December showed two problems that shaped these versions:

- The Wazuh discovery rule also went off on `net user ... /add`. Rule 5 skips account changes and needs three different tools.
- Command-line logging puts typed passwords into the SIEM. The sample logs use `net user <name> * /add`, which asks for the password instead.

## Run the checks

```bash
pip install -r tests/requirements.txt
python tests/run_rules.py

npm install @kusto/language-service-next
node tests/check_syntax.js
```

To try the rules on Microsoft's engine, paste [load-sample-logs.kql](sample-logs/load-sample-logs.kql) into a [free Azure Data Explorer cluster](https://learn.microsoft.com/en-us/azure/data-explorer/start-for-free-web-ui), then paste any rule.

## What's in here

```
detections/     The five rules
sample-logs/    The events as CSV, and a script that loads them into Azure Data Explorer
tests/          The two checks above
results/        Output of the last test run
GUIDE.md        Learn KQL by building these rules, from zero
LIVE-SETUP.md   Run it in a real Sentinel workspace, then delete it
```

Built with AI assistance.
