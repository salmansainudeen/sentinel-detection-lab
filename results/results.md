# Test results

Written by `python tests/run_rules.py`. Engine: chDB (ClickHouse's KQL dialect), not Microsoft's.

Sample events loaded: 63

`load-sample-logs.kql` holds the same events as the CSV: yes

## 01_brute_force: PASS

2 alert(s), 2 expected.

```json
{"TimeGenerated": "2026-12-21 10:01:40.000", "Computer": "WIN-LAB01", "IpAddress": "203.0.113.5", "User": "labadmin", "Failures": 8, "FirstFail": "2026-12-21 10:01:05.000"}
{"TimeGenerated": "2026-12-21 12:00:30.000", "Computer": "WIN-LAB01", "IpAddress": "203.0.113.9", "User": "administrator", "Failures": 6, "FirstFail": "2026-12-21 12:00:00.000"}
```

## 02_password_spray: PASS

1 alert(s), 1 expected.

```json
{"TimeGenerated": "2026-12-21 11:21:40.000", "IpAddress": "198.51.100.7", "Accounts": 6, "Failures": 6, "Users": ["user1", "user2", "user3", "user4", "user5", "user6"]}
```

## 03_success_after_failures: PASS

1 alert(s), 1 expected.

```json
{"TimeGenerated": "2026-12-21 10:02:10.000", "Computer": "WIN-LAB01", "IpAddress": "203.0.113.5", "User": "labadmin", "LogonType": 3, "Failures": 8, "LastFail": "2026-12-21 10:01:40.000"}
```

## 04_new_admin: PASS

3 alert(s), 3 expected.

```json
{"TimeGenerated": "2026-12-21 10:08:01.000", "Computer": "WIN-LAB01", "What": "New account created", "DoneBy": "WIN-LAB01\\labadmin", "TargetAccount": "WIN-LAB01\\labtest", "TargetSid": "S-1-5-21-1111111111-2222222222-3333333333-1010", "MemberSid": ""}
{"TimeGenerated": "2026-12-21 10:08:16.000", "Computer": "WIN-LAB01", "What": "Added to Administrators", "DoneBy": "WIN-LAB01\\labadmin", "TargetAccount": "Builtin\\Administrators", "TargetSid": "S-1-5-32-544", "MemberSid": "S-1-5-21-1111111111-2222222222-3333333333-1010"}
{"TimeGenerated": "2026-12-21 13:20:01.000", "Computer": "WIN-LAB01", "What": "New account created", "DoneBy": "WIN-LAB01\\deploy", "TargetAccount": "WIN-LAB01\\kiosk", "TargetSid": "S-1-5-21-1111111111-2222222222-3333333333-1011", "MemberSid": ""}
```

## 05_discovery_burst: PASS

1 alert(s), 1 expected.

```json
{"TimeGenerated": "2026-12-21 10:06:03.000", "Computer": "WIN-LAB01", "SubjectUserName": "labadmin", "Tools": 4, "Commands": ["net user", "nltest /domain_trusts", "systeminfo", "whoami /all"]}
```

## Events that must not alert

| Rule | Who | Why it stays quiet | Result |
|---|---|---|---|
| 01_brute_force | svc_backup | 5 failures spread over 24 minutes | quiet |
| 01_brute_force | svc_print | local service failures with no address | quiet |
| 01_brute_force | 198.51.100.7 | a spray, one failure per account | quiet |
| 01_brute_force | 203.0.113.44 | KNOWN GAP: 6 failures in 40 seconds, split 3 + 3 by the 14:05 window edge | quiet |
| 02_password_spray | 203.0.113.5 | many failures, but one account | quiet |
| 03_success_after_failures | jdoe | 2 typos, then the right password | quiet |
| 03_success_after_failures | 203.0.113.9 | brute force that never got in | quiet |
| 04_new_admin | helpdesk | added someone to Remote Desktop Users, not Administrators | quiet |
| 05_discovery_burst | monitor | whoami five times is one tool, not five | quiet |
| 05_discovery_burst | asmith | only two tools | quiet |
| 05_discovery_burst | deploy | net user /add is account creation, so two tools are left | quiet |
