# Run it in a live Sentinel workspace

These rules have been tested on sample logs only. This page is how to run them for real, with your own Windows test machine.

Costs and limits below are from Microsoft's own pages, read on 25 December 2026. Check them again on the day.

## Before you start

- An Azure free account needs a phone number and a credit or debit card that isn't prepaid. Microsoft may hold about $1 on the card for a short time to check it.
- You get $200 of credit for **30 days from sign-up**. Microsoft says it won't charge you unless you choose to move to pay-as-you-go. So sign up only when you have a few free days.
- Sentinel's trial covers the first **10 GB a day for 31 days** on a new workspace. One test machine sends far less than that.
- Use a **virtual machine**, not your everyday laptop. Microsoft supports the link to Azure (Azure Arc) on Windows 10 and 11 only when the machine stays on and online, like a server.

## 1. Budget alert first

- [ ] In the [Azure portal](https://portal.azure.com), open **Subscriptions**, your subscription, then **Budgets**, then **Add**.
- [ ] Set a small monthly amount, such as $5, with email alerts at 50% and 90% of actual cost.

A new subscription can take up to 48 hours before it allows a budget. If it refuses, wait and do this first. A budget only sends email. It doesn't stop anything, and cost figures can be a day late.

## 2. Make the workspace

- [ ] Search for **Microsoft Sentinel**, select **Create**, then **Create a new workspace**.
- [ ] Make a new resource group called `sentinel-lab` and put **everything** in it, so one delete removes the lot.
- [ ] Select the new workspace and **Add** Sentinel to it.

New workspaces usually open in the [Defender portal](https://security.microsoft.com), where Sentinel now lives. Sentinel is due to leave the Azure portal in 2027.

## 3. Turn on the right Windows logs

In an admin Command Prompt on the test machine (English Windows):

```cmd
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"User Account Management" /success:enable
auditpol /set /subcategory:"Security Group Management" /success:enable
auditpol /set /subcategory:"Process Creation" /success:enable
reg add HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
```

Without the last two lines, rule 5 has nothing to read. The last one also means that any password typed on a command line ends up in the logs.

## 4. Send the logs to Sentinel

- [ ] In the Azure portal, search for **Azure Arc**, add one machine, and run the script it gives you on the test machine.
- [ ] In Sentinel's **Content hub**, install **Windows Security Events**.
- [ ] Under **Data connectors**, open **Windows Security Events via AMA**, add a data collection rule, pick your machine, and choose the **Common** event set. It includes all five event IDs used here.
- [ ] Wait a while, then check that logs arrive:

```kql
SecurityEvent
| summarize Events = count(), Last = max(TimeGenerated) by EventID
```

## 5. Create the rules

For each file in `detections/`: **Analytics**, **Create**, **Scheduled query rule**. Paste the file in as the rule query. The schedule, severity and ATT&CK technique are in its first lines. Set the alert threshold to **greater than 0**, and map the entities:

| Rule | IP entity | Account entity | Host entity |
|---|---|---|---|
| 1 Brute force | `IpAddress` | `User` | `Computer` |
| 2 Password spray | `IpAddress` | | |
| 3 Success after failures | `IpAddress` | `User` | `Computer` |
| 4 New admin | | `DoneBy` | `Computer` |
| 5 Discovery burst | | `SubjectUserName` | `Computer` |

Each search overlaps the one before, so nothing falls between two runs. The same activity can then alert twice, which you can handle with the rule's suppression or incident grouping settings.

## 6. Set them off, on your own machine only

| Rule | What to do |
|---|---|
| 1 | 6 wrong passwords for one test account, from a second machine |
| 2 | One wrong password each for 5 test accounts, from a second machine |
| 3 | 5 wrong passwords, then the right one |
| 4 | `net user labtest * /add`, then `net localgroup Administrators labtest /add` |
| 5 | `whoami /all`, `net user`, `systeminfo`, `nltest /domain_trusts` within a few minutes |

Afterwards: `net user labtest /delete`

## 7. Tick off only what really happened

- [ ] All five rules created
- [ ] Rule 1 fired, screenshot saved
- [ ] Rule 2 fired, screenshot saved
- [ ] Rule 3 fired, screenshot saved
- [ ] Rule 4 fired, screenshot saved
- [ ] Rule 5 fired, screenshot saved
- [ ] One incident worked from start to close, with notes on what I decided and why
- [ ] README status table updated to match

Before a screenshot goes public, hide your subscription ID, tenant name, email and home IP address.

## 8. Delete it all

- [ ] On the test machine: `azcmagent disconnect`, then uninstall the Azure Connected Machine Agent.
- [ ] In the Azure portal, delete the `sentinel-lab` resource group. Removing only Sentinel leaves the workspace behind, and that can still cost money.
- [ ] Check **Cost analysis** two days later. If you're finished with Azure, cancel the subscription.

## Microsoft's pages

- [Sentinel costs and free trial](https://learn.microsoft.com/en-us/azure/sentinel/billing)
- [Azure free account](https://azure.microsoft.com/en-us/pricing/purchase-options/azure-account)
- [Budgets](https://learn.microsoft.com/en-us/azure/cost-management-billing/costs/tutorial-acm-create-budgets)
- [Set up Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/quickstart-onboard)
- [Azure Arc requirements](https://learn.microsoft.com/en-us/azure/azure-arc/servers/prerequisites)
- [Create a scheduled rule](https://learn.microsoft.com/en-us/azure/sentinel/create-analytics-rules)
