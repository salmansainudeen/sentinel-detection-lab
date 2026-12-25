# Learn this lab from zero

Two sittings. You type every query yourself, so by the end you can explain each rule because you built it.

**How to use it:** read the question, say out loud what you think the answer is, type your try, run it. Open a hint only when stuck, and the answer only after a real try. Change one thing in each query and guess what will happen before you run it.

| Sitting | Level | You learn | Time |
|---|---|---|---|
| **First, 90 min** | 0 | What Sentinel is, and getting a free place to run KQL | 20 min |
| | 1 | Look at logs: `take`, `where`, `project`, `sort` | 25 min |
| | 2 | Count things: `summarize`, `count`, `dcount`, `bin`. You build rules 1 and 2 | 45 min |
| **Second, 60 min** | 3 | Join two searches: did the attacker get in? You build rule 3 | 30 min |
| | 4 | Match exact events: new admins and discovery tools. Rules 4 and 5 | 30 min |

---

## Level 0: what it is, and set-up

**Microsoft Sentinel** is a SIEM, the same kind of tool as Wazuh, but in Microsoft's cloud.

| In Wazuh | In Sentinel |
|---|---|
| Agent | Azure Monitor Agent |
| Manager and indexer | Log Analytics workspace (where logs sit in tables) |
| Rule in XML | Analytics rule: a KQL query that runs on a schedule |
| Alert | Alert, grouped into an incident |
| `frequency` + `timeframe` | `summarize count()` + `bin(TimeGenerated, 5m)` |
| `same_field` | the column after `by` |

One big difference: Wazuh checks each event as it arrives. A scheduled Sentinel rule wakes up every few minutes and searches the last few minutes of logs.

**KQL** is the search language. You start with a table and pass it through steps, one per line, each starting with `|`.

**Get a free place to practise.** Azure Data Explorer runs the same language. Microsoft's page says the free cluster needs a Microsoft account, but no Azure subscription and no card.

1. Open <https://aka.ms/kustofree> and sign in with a Microsoft account.
2. Select **Create cluster** and give it any name. Name the database `lab`. Read the terms, and tick the box if you accept them.
3. When it's ready, open **Query** on the left and click your `lab` database so it's selected.
4. Paste all of [`sample-logs/load-sample-logs.kql`](sample-logs/load-sample-logs.kql) and press **Run**.
5. Run this. You should get **63**.

```kql
SecurityEvent
| count
```

> The editor treats a blank line as the end of a query. Leave no blank lines inside one.

The table is called `SecurityEvent` because that's its real name in Sentinel. The 63 events are made up: one day on a fake machine called WIN-LAB01.

**Event IDs you need:** 4624 good logon, 4625 failed logon, 4688 program started, 4720 account created, 4732 added to a local group.

---

## Level 1: look at the logs

**1.1** Show any 10 events.

<details><summary>Answer</summary>

```kql
SecurityEvent
| take 10
```
</details>

**1.2** Show only the failed logons. How many are there?

<details><summary>Hint</summary>

`where` keeps the rows that match. "Equals" is two equal signs: `==`. End with `| count` to get the number.
</details>
<details><summary>Answer: 39</summary>

```kql
SecurityEvent
| where EventID == 4625
| count
```
</details>

**1.3** There are too many columns. For the failed logons, show only the time, account and address, oldest first.

<details><summary>Hint</summary>

`project` picks columns: `TimeGenerated`, `TargetUserName`, `IpAddress`. Then `sort by ... asc`.
</details>
<details><summary>Answer</summary>

```kql
SecurityEvent
| where EventID == 4625
| project TimeGenerated, TargetUserName, IpAddress
| sort by TimeGenerated asc
```
</details>

**Stop and think.** Scroll through that list. Which addresses look bad to you, and why? Write down your guess, because Level 2 will prove it.

---

## Level 2: count things (rules 1 and 2)

**2.1** How many failures came from each address? Most first.

<details><summary>Hint</summary>

`summarize Failures = count() by IpAddress`. In plain words: make one pile per address, then count each pile.
</details>
<details><summary>Answer</summary>

```kql
SecurityEvent
| where EventID == 4625
| summarize Failures = count() by IpAddress
| sort by Failures desc
```

`203.0.113.5` is top with 8. But `198.51.100.7`, `203.0.113.9`, `203.0.113.44` and `-` all have 6, so counting alone can't tell them apart.
</details>

**2.2** Also show how many *different* accounts each address tried. Which one is the odd one out?

<details><summary>Hint</summary>

`dcount(TargetUserName)` counts different values. You can put two counts in one `summarize`, with a comma between them.
</details>
<details><summary>Answer</summary>

```kql
SecurityEvent
| where EventID == 4625
| summarize Failures = count(), Accounts = dcount(TargetUserName) by IpAddress
| sort by Accounts desc
```

`198.51.100.7` tried 6 accounts once each. That's a **password spray**: one guess per account, so nobody gets locked out. The others hammered one account, which is **brute force**.
</details>

**2.3** `svc_backup` has 5 failures. Is it an attack? Look at the times.

<details><summary>Answer</summary>

```kql
SecurityEvent
| where EventID == 4625 and TargetUserName == "svc_backup"
| project TimeGenerated, IpAddress
| sort by TimeGenerated asc
```

One failure every 6 minutes from an inside address. That's a job with an old password, not a person guessing. Speed matters, so the rule needs time in it.
</details>

**2.4** Build **rule 1**: 5 or more failures on one account from one address inside 5 minutes.

<details><summary>Hint 1</summary>

`bin(TimeGenerated, 5m)` rounds every time down to a 5-minute box: 10:00, 10:05, 10:10. Put it after `by` to get one pile per box.
</details>
<details><summary>Hint 2</summary>

A second `where` after `summarize` filters the piles instead of the events.
</details>
<details><summary>Answer</summary>

```kql
SecurityEvent
| where EventID == 4625
| where IpAddress !in ("-", "")
| extend User = tolower(TargetUserName)
| summarize Failures = count() by IpAddress, User, Window = bin(TimeGenerated, 5m)
| where Failures >= 5
```

Two rows: `203.0.113.5` and `203.0.113.9`. The `"-"` line drops failures made on the machine itself, which have no address. `extend` adds a column, and `tolower` makes `LabAdmin` and `labadmin` count as one person.

Now open [`detections/01_brute_force.kql`](detections/01_brute_force.kql). It's this, plus the first and last failure times.
</details>

**2.5** `203.0.113.44` failed 6 times in 40 seconds, but rule 1 didn't show it. Why?

<details><summary>Hint</summary>

Look at its times, then think about where the 5-minute boxes start and end.
</details>
<details><summary>Answer</summary>

Three failures landed before 14:05 and three after. Each box holds only 3, so neither reaches 5. This is a real weakness of fixed boxes. It's in the sample data on purpose, and it makes a very good interview answer.

One fix is to drop `bin` and let the rule's schedule be the window: run every 5 minutes over the last 10, and count per address and account. Each search then overlaps the one before.
</details>

**2.6** Build **rule 2**, the spray, yourself: 5 or more *different* accounts from one address inside 10 minutes. Then compare it with [`detections/02_password_spray.kql`](detections/02_password_spray.kql). `make_set(User)` in that file lists the names it found.

**End of the first sitting.** Before you stop, say out loud in a minute: what brute force is, what a spray is, and which line of each rule tells them apart.

---

## Level 3: did they get in? (rule 3)

Someone failing is noise. Someone failing and *then succeeding* is what you escalate.

**3.1** Show all the good logons. Can you spot the attacker by eye?

<details><summary>Answer</summary>

```kql
SecurityEvent
| where EventID == 4624
| project TimeGenerated, TargetUserName, IpAddress, LogonType
| sort by TimeGenerated asc
```

Three rows. `labadmin` from `203.0.113.5` is the same address that failed 8 times a minute earlier. You matched two lists in your head. A `join` does that for you.
</details>

**3.2** Write it as a join: the good logons, matched with the addresses and accounts that failed 5 or more times.

<details><summary>Hint 1</summary>

The shape is `good logons | join kind=inner ( failed logons, counted ) on IpAddress, User`. `inner` means keep only rows found on both sides.
</details>
<details><summary>Hint 2</summary>

In the failed part, also keep `LastFail = max(TimeGenerated)`. After the join, keep only logons later than `LastFail`.
</details>
<details><summary>Answer</summary>

```kql
SecurityEvent
| where EventID == 4624
| extend User = tolower(TargetUserName)
| join kind=inner (
    SecurityEvent
    | where EventID == 4625
    | extend User = tolower(TargetUserName)
    | summarize Failures = count(), LastFail = max(TimeGenerated) by IpAddress, User
    | where Failures >= 5
  ) on IpAddress, User
| where TimeGenerated > LastFail
| project TimeGenerated, IpAddress, User, Failures
```

One row: `labadmin`, 8 failures, then in at 10:02:10. `jdoe` isn't there, because two typos is normal.

[`detections/03_success_after_failures.kql`](detections/03_success_after_failures.kql) adds one thing: the good logon must come within 30 minutes of the last failure.
</details>

**3.3** Why join on the user name and not on `TargetAccount`, which holds domain and name together? Look at both columns for labadmin's failed and good logons.

<details><summary>Answer</summary>

The failures say `WORKGROUP\LabAdmin` and the good logon says `WIN-LAB01\labadmin`. The attacker's tool chose the first domain. Windows filled in the second. Joining on the full account would find nothing, and you'd miss the break-in.
</details>

---

## Level 4: exact events (rules 4 and 5)

**4.1** Show new accounts, and anyone added to the local Administrators group.

<details><summary>Hint</summary>

You need `or` with brackets: 4720, or (4732 and the right group). The group's name is in `TargetUserName`.
</details>
<details><summary>Answer</summary>

```kql
SecurityEvent
| where EventID == 4720 or (EventID == 4732 and TargetUserName == "Administrators")
| project TimeGenerated, EventID, SubjectAccount, TargetAccount, TargetSid, MemberSid
```

Three rows. `labadmin` made an account and put it in Administrators 15 seconds later. `deploy` made one called `kiosk`.
</details>

**4.2** On a French Windows the group is called *Administrateurs*. How would you make the rule work there too?

<details><summary>Answer</summary>

Match the group's ID, not its name. The local Administrators group is always `S-1-5-32-544`, in every language. That's why [`detections/04_new_admin.kql`](detections/04_new_admin.kql) uses `TargetSid == "S-1-5-32-544"`.
</details>

**4.3** The 4732 event doesn't name the new admin. How do you know who it was?

<details><summary>Answer</summary>

Its `MemberSid` ends in `-1010`. The 4720 event 15 seconds earlier has the same ID in `TargetSid`, and that one is `labtest`.
</details>

**4.4** An attacker who has just got in looks around with `whoami`, `net user`, `systeminfo`. List every program run, grouped by user.

<details><summary>Answer</summary>

```kql
SecurityEvent
| where EventID == 4688
| summarize Runs = count(), Tools = dcount(Process), Commands = make_set(CommandLine) by SubjectUserName
```

`monitor` ran one tool 5 times. `labadmin` ran several different ones. Different tools close together is the signal, not the number of runs.
</details>

**4.5** Open [`detections/05_discovery_burst.kql`](detections/05_discovery_burst.kql) and explain every line out loud. Two lines need a reason:

- Why does it skip command lines with `/add` and `/delete`?
- Why is `net1.exe` not in the list?

<details><summary>Answer</summary>

`net user bob /add` creates an account. That's rule 4's job, not looking around. The Wazuh version of this rule matched the program name only and went off 8 times on exactly this, so the fix came from a real test.

Windows starts `net1.exe` by itself when you run `net user`. Counting both would make one command look like two tools. The cost is that an attacker who runs `net1.exe` directly isn't counted.
</details>

**4.6** Close the guide and write rule 1 from memory. If you get stuck, note where, and do it again tomorrow.

**You're done when** you can write rule 1 from memory, explain rule 3's join in a minute, and say what each rule misses. Next step: [run it live](LIVE-SETUP.md).
