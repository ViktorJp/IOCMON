# IOCMON v2.5.5
Asus-Merlin IDS/IPS Security Intelligence Monitor

Modified: Jan-02-2027

> **License:** GPLv3 with additional terms (§7c/§7e) — see [`NOTICE.md`](./NOTICE.md). The code is free to fork and modify; the name **IOCMON** is reserved for this project — see [`TRADEMARK.md`](./TRADEMARK.md) before publishing a rebrand or fork.

![The IOCMON main screen in an SSH window](screenshots/iocmon-dashboard.png)

![The IOCMON tab in the router's web interface](screenshots/iocmon-web-dashboard.png)

This guide describes IOCMON v2.5.5 and web page v1.7.4. Every screenshot shows a made-up router: the devices, addresses,
sites, malware names and scores in them are invented.

## Contents

- [What is IOCMON?](#what-is-iocmon)
- [Getting started](#getting-started): [what you need](#what-you-need) · [install](#1-install) · [first run](#2-first-run) ·
  [start the monitor](#3-start-the-monitor) · [back to the main screen](#4-back-to-the-main-screen)
- [The main screen](#the-main-screen): [hotkeys](#hotkeys) · [the alert banner](#the-alert-banner) ·
  [the Recent panel](#the-recent-panel) · [device names](#device-names) · [storage problems](#storage-problems)
- [Alerts](#alerts): [severity](#severity) · [alert emails](#alert-emails) · [the daily summary](#the-daily-summary-email) ·
  [allowing a trusted item](#allowing-a-trusted-item) · [reducing false positives](#reducing-false-positives)
- [The Configuration Menu](#the-configuration-menu)
  - [Mode of Operation (Q, B, S)](#mode-of-operation-q-b-s)
  - [1 to 4: storage, feeds and scans on demand](#1-3-and-4-storage-feed-refresh-and-scan)
  - [2: Feed Sources, Reputation, API Keys and Lookups](#2-feed-sources-reputation-api-keys-and-lookups)
  - [5: OTX AlienVault Threat Report](#5-otx-alienvault-threat-report)
  - [6: Reset](#6-reset-to-default-settings) · [7: Import/Export](#7-importexport-settings) · [8: Update](#8-update-iocmon) ·
    [9: Entware Components](#9-optional-entware-components)
  - [10: Advanced Settings](#10-advanced-settings): [Alerting](#101-alerting--notifications) · [DNS Watch](#102-dns-watch--tunneling-detection) ·
    [Brute-Force](#103-brute-force-login-detection) · [Filesystem & Cron](#104-filesystem-integrity--cron-watch) ·
    [Network & System](#105-network--system-watches) · [General](#106-general--script-behavior)
  - [11: Uninstall](#11-uninstall-iocmon)
- [The web page](#the-web-page): [buttons](#buttons) · [logs](#logs) · [Exceptions and Recently Blocked](#exceptions-and-recently-blocked) ·
  [Threat View](#threat-view)
- [IOCMON Authenticity and updates](#iocmon-authenticity-and-updates)
- [Reference](#reference): [commands](#commands) · [logs and their rotation](#logs-and-their-rotation) · [files](#files)

---

## What is IOCMON?

IOCMON is a lightweight, always-on security-intelligence monitor for Asus-Merlin routers. It runs in the background, watches
your router from several angles at once, and compares what it sees with public lists of known threats (indicators of
compromise, or IoCs), so you hear about signs of compromise early.

| It watches | For |
|---|---|
| **Connections** | Devices on your network talking to known-malicious IP addresses |
| **DNS lookups** | Devices looking up known-malicious or newly registered look-alike domains, and patterns that suggest DNS tunneling. Lookups come from the router's dnsmasq (NextDNS included), AdGuard Home, Pi-hole or Technitium DNS Server |
| **Files** | New, changed, deleted and permission-changed files in the folders you choose, and files matching known-malware hashes |
| **Logins** | Bursts of failed SSH (dropbear) or router web logins, and slow attempts spread over hours. Failed web logins and SSH logins for user names that don't exist both count |
| **Router settings** | Changes to security-relevant settings (SSH/Telnet access, WAN DNS), new port-forward, DMZ and UPnP rules, and new scheduled (cron) jobs |

**Why run it:**

- **No extra hardware, no cloud service.** Everything runs on your router, with a USB drive for the threat lists. Nothing
  leaves your network except the downloads of the lists, update checks and, if you turn it on, the AbuseIPDB lookup of an
  address that raised an alert.
- **Real threat intelligence.** Lists from Feodo Tracker, Spamhaus, NetAPI.com, URLhaus, ThreatFox, Q-Feeds and Stamus
  Networks. Three need no account.
- **It says what happened.** Alerts name the device, the threat list and the malware family; changed files are listed by name.
- **Email through AMTM.** Several alerts from one check arrive as one email, or everything waits for one daily summary.
- **It can act.** With Skynet installed, IOCMON can have Skynet block the addresses on its lists. It can also quarantine a file
  that matches a malware hash: it removes the execute permission and renames the file, and never deletes it.
- **Built against false alarms.** Ready-made modes, severity levels, an *Allowed* switch, and exception lists for sites,
  addresses, files, cron jobs and trusted UPnP devices. List entries in private, loopback, CGNAT, multicast and other reserved
  ranges are dropped (and logged), because they can't name a remote host and would only match your own network.

---

## Getting started

### What you need

- An Asus router running **Asuswrt-Merlin**, with *JFFS custom scripts and configs* enabled (Administration → System). The web
  page needs firmware 386.1 or later.
- **A USB drive** (recommended). Without one, IOCMON runs in a reduced JFFS-only mode with a smaller set of lists.
- **Entware**, installed through AMTM, for the `timeout` command (required) and a few
  [optional packages](#9-optional-entware-components) such as `screen`.
- For email alerts: AMTM's email settings filled in.

### 1. Install

Copy `iocmon.sh` to `/jffs/scripts/iocmon.sh` on your router and make it executable:

```
chmod +x /jffs/scripts/iocmon.sh
```

IOCMON needs Entware's `timeout` command (package `coreutils-timeout`). On some firmware builds an `nvram` or `cru` call can
hang and never return. IOCMON runs each of these calls through `timeout`, which stops it after 10 seconds, and then reuses the
last value it read. If `timeout` is missing when IOCMON starts, it offers to install it: type y or n and press Enter while a
60-second countdown runs. Without an answer, or if you decline, IOCMON carries on without it, logs a warning, and asks again at
the next start. You can also install it later from Configuration Menu (9), item 4.

### 2. First run

```
sh /jffs/scripts/iocmon.sh -setup
```

With no settings saved yet, IOCMON takes you through a short setup:

1. **Storage.** IOCMON finds the USB drives that are mounted; confirm the one it found, or pick from a list. With no drive you
   can go on in **JFFS-only mode**: a smaller set of lists, and a file watch that covers only the JFFS folders (the bare
   `/tmp/mnt/` entry in the watched folders is skipped, so other drives are never scanned into flash).
2. **Import (optional).** Load a `.ioc` file [exported](#7-importexport-settings) from an earlier install. It replaces the
   mode and API key steps, and setup goes straight to the web page question.
3. **Mode of Operation.** Choose **Q** (Quiet), **B** (Balanced, also when you just press Enter) or **S** (Security Analyst).
   Setup lists every setting the mode changed. See [Mode of Operation](#mode-of-operation-q-b-s).
   Security Analyst turns on DNS watch, which turns on dnsmasq's query log (`log-queries` in `dnsmasq.conf.add`) and restarts
   dnsmasq. If AdGuard Home answers DNS on the router, add its login at
   [Advanced Settings → DNS Watch](#102-dns-watch--tunneling-detection), item 12, instead.
4. **API keys.** A note lists the optional services that need a free key and where to get one. Setup doesn't ask for keys; enter
   them later in Configuration Menu (2).
5. **Web page.** Answer `y` to add the IOCMON tab under the router's **Addons** menu. If the firmware can't show add-on pages, or
   the page can't be downloaded, setup says so and carries on; you can turn it on later in
   [10.6](#106-general--script-behavior), item 9.

Autostart and automatic updates stay off in every mode; both are in [10.6](#106-general--script-behavior).

![Choosing the Mode of Operation during setup](screenshots/iocmon-setup-mode.png)

Run with `-setup`, IOCMON then opens the Configuration Menu. Started as the monitor, it downloads its first threat lists and
starts scanning.

### 3. Start the monitor

Connections, DNS lookups, logins and router settings are only watched while the monitor runs. Start it in the background, in a
SCREEN session that keeps running after you close the SSH window:

```
sh /jffs/scripts/iocmon.sh -screen -now
```

To start it after every reboot, turn on *Launch IOCMON automatically in the background after a reboot*
([10.6](#106-general--script-behavior), item 4). It hooks the router's `post-mount` script, so IOCMON starts once the USB drive
is ready.

Feed updates and file scans also have their own cron entries, which IOCMON writes whenever you save a setting. These run even
while the monitor doesn't.

### 4. Back to the main screen

```
sh /jffs/scripts/iocmon.sh -screen
```

or just `iocmon`, the shell shortcut IOCMON registers for you. Press `e` to leave the screen with IOCMON still running.

---

## The main screen

![The main screen](screenshots/iocmon-dashboard.png)

| Part | What it shows |
|---|---|
| **Feeds, Sources** | How many indicators are loaded, how often most lists refresh, the time of the oldest download, and the count per source: `tf` ThreatFox, `sh` Spamhaus, `fd` Feodo Tracker, `na` NetAPI, `uh` URLhaus, `qf` Q-Feeds, `st` Stamus |
| **Last Alert, Alerts Today** | The newest alert, today's count, the latest AbuseIPDB score with its address and country, and how many of the day's lookups are used |
| **conntrack, dns, auth, nvram, fs-integrity** | Whether each watch is on, what it covered and when it last ran. The line under `dns` names where lookups are read from |
| **Email, Cron, Router, Storage** | Email state and hourly limit, the scheduled jobs, router model and load, the storage folder and its free space |
| **Filesystem Integrity** | The last scan, each watched folder with its number of files, and the four lists of changes; `1` to `4` open them |
| **IOCMON Authenticity** | Whether the script and web page are genuine, with the signing date, key and method. See [IOCMON Authenticity and updates](#iocmon-authenticity-and-updates) |
| **Recent IoC Detections** | The last 10 detections, colored by [severity](#severity). `[1]`, `[2]`... number the DNS entries for the `z` hotkey |
| **Bottom line** | The countdown to the next check and the main hotkeys |

### Hotkeys

Type the letter and press Enter:

| Key | Action |
|---|---|
| `c` | Open the Configuration Menu |
| `f` | Refresh the threat lists now. URLhaus is left out until [its own interval](#urlhaus-and-threatfox) is up |
| `i` | Scan the watched files now |
| `1` to `4` | Open the list of New / Modified / Deleted / Permission-changed files |
| `t` | Simulate a detection with a real indicator from the loaded lists, to confirm that alerts and email work. It includes a live AbuseIPDB lookup when that check is on |
| `a` | Acknowledge the red alert banner |
| `l` | View the activity log |
| `p` | Pause or resume the countdown. While paused you can use any menu and come back without starting a new check |
| `e` | Leave the SCREEN window (detach) with IOCMON still running. This also resumes a paused countdown |
| `x` | Stop IOCMON, after asking "Are you sure you wish to Exit" |
| `d` `o` `h` `u` | Switch the Recent panel to Dropbear login attempts, IoC detections, the Hash-check log or the Reputation log |
| `v` | View the full log behind the Recent panel |
| `r` | Clear the log behind the Recent panel, after a confirmation. `r!` clears it at once |

While the Recent panel shows IoC detections:

| Key | Action |
|---|---|
| `z` | Mark a numbered DNS entry's domain [Allowed](#allowing-a-trusted-item) for 1 day, 7 days or always |
| `m` | Show or hide the panel's two extra hotkeys, `n` and `s` |
| `n` | A quick [OTX report](#5-otx-alienvault-threat-report): the last 7 days, newest first |
| `s` | Skynet's [Recently Blocked](#recently-blocked) list; `e` there returns to the main screen |

In the menus, `e` goes back one level and `e!` closes every menu at once; settings are saved either way. Ctrl-C stops IOCMON from
anywhere and removes its lock file.

### The alert banner

![The red alert banner above the main screen](screenshots/iocmon-alert.png)

A red banner stays on the screen after a detection until you press `a` (or **Acknowledge** on the web page). It shows how many
alerts are waiting and the newest one. [10.1](#101-alerting--notifications) sets which alerts raise it and whether it appears at
the top or the bottom of the screen.

### The Recent panel

The panel shows the last entries of one of four logs. Press `u`, for example, for the Reputation log:

![The Recent panel showing the Reputation log](screenshots/iocmon-reputation.png)

| Key | Log | Holds |
|---|---|---|
| `o` | IoC Detections | Every detection, with its severity |
| `d` | Dropbear | Failed SSH logins |
| `h` | Hash-check | Every new or changed file that was compared with the malware hashes, match or not |
| `u` | Reputation | Every AbuseIPDB lookup, or why one was skipped |

### Device names

Connection and DNS alerts name the local device when the router knows it, wired and wireless alike, for example
`192.168.50.21 [Living-Room-TV]->www.example.com`. IOCMON uses the name you gave the device in the router's client list, otherwise
its DHCP reservation name, the name the router's network map found, or its DHCP hostname. The name is saved with the alert, so
logs, emails, the web page and Threat View show the name the device had at that time. Exceptions, the OTX report and the check
for repeat alerts use the address only.

### Storage problems

Every cycle, IOCMON checks that its USB drive is mounted and can be written.

| Drive | What still works |
|---|---|
| **Read-only** (the router does this after a drive or filesystem error) | Connections and DNS lookups are still compared with the lists on the drive. List updates, file scans and the alert history pause |
| **Missing** | Comparing with the lists pauses too |

In both cases IOCMON logs one ERROR, shows a red STORAGE WARNING banner on the main screen and the web page, moves its activity
log to JFFS and, with alert email on, sends one email; another follows when the drive is back. Repeat alerts are still held back
for 6 hours. Repair a read-only drive with a filesystem check (AMTM's disk check) or replace it. IOCMON resumes by itself and adds
the lines logged on JFFS to the log on the drive.

---

## Alerts

### Severity

| Severity | What gets it |
|---|---|
| **Critical** (red) | A connection to a listed IP; a file matching a malware hash; changes to `.ssh`, startup scripts, `*.conf.add` files, critical `/etc` files or permissions; new executables; new cron entries; new port-forward or UPnP rules; brute-force logins; changes to watched router settings; an escalated DNS match (below); the `t` test |
| **Warning** (yellow) | A DNS lookup of a listed domain; a change to `wan_dns`, `wan0_dns` or `wan1_dns`, which the firmware rewrites itself when the WAN reconnects |
| **Info** (gray) | DNS tunneling hints; a DNS match on a [shared-hosting domain](#dns-exceptions-and-shared-hosting-domains), or one whose answer address AbuseIPDB marks as whitelisted; a match on Stamus's entropy list |

**When a DNS match becomes Critical:** ThreatFox lists the domain as a botnet command server, or the AbuseIPDB check scores the
domain's address at or above the setting in [10.1](#101-alerting--notifications), item 5 (75% by default). Malware hosts are often
new and have few reports, so most real DNS matches stay Warning. The score never stops an alert; it only raises it.

**When it stays Info anyway:** the domain is on the shared-hosting list, or its answer address is whitelisted by AbuseIPDB (large
providers such as Google). Malware sometimes keeps its settings on sites like YouTube, so lists can name those sites although
visiting them is harmless.

The **alert level** (10.1, item 4) decides which alerts raise the banner and send email: *All Alerts*, or *Critical Only*, the
default for new installs. Warning and Info alerts are always written to the logs and shown on the web page. The same alert is
raised at most once every 6 hours.

### Alert emails

![An alert email for a DNS lookup of a listed domain](screenshots/iocmon-email-alert.png)

Emails are sent through AMTM's email settings; `sh /jffs/scripts/iocmon.sh -email` sends a test. Several alerts from one check
arrive as one email. Each names the device, the threat list, the malware family and what to do, with links to URLhaus, ThreatFox
or AbuseIPDB where they apply.

- Some mail providers refuse mail that names a flagged domain. IOCMON then sends a short notice without the indicators.
- If mail can't be sent at all, the alerts are kept and tried again every 10 minutes, up to 6 times.

### The daily summary email

One email a day with everything found in the last 24 hours. Quiet Mode turns it on, or turn it on yourself in
[10.1](#101-alerting--notifications), items 7 to 9.

<details>
<summary>Show screenshot</summary>

![The daily summary email](screenshots/iocmon-email-summary.png)

</details>

- Findings come first, the most serious at the top. Each appears once, with the threat list or check that found it, the device,
  how often and when it was seen, and one line on what to do.
- A status section follows: when IOCMON last finished a scan, the storage, when the threat lists were last updated, how many
  indicators each holds, and the detections by type.
- It is sent at its set time (08:00 by default) by its own cron entry. If the router was off then, it goes out when IOCMON next
  runs. A failed send is tried again hourly, up to three times a day.
- On a day with nothing found no email is sent, unless you turn on *Also send the summary on days with nothing found*.

### Allowing a trusted item

When IOCMON flags something you know is harmless, or a site you trust is blocked, mark it **Allowed** for **1 day**, **7 days** or
**Always**.

![Marking a domain Allowed with the z hotkey](screenshots/iocmon-allow.png)

| Where | How |
|---|---|
| Main screen | The `z` hotkey, for DNS entries |
| Skynet's [Recently Blocked](#recently-blocked) list | 10.5, item 7, or `m` then `s` on the main screen |
| [10.1](#101-alerting--notifications), item 10 | Lists the items allowed for 1 or 7 days, to change or end them |
| Web page | The *Allowed* switch on a log row, a Recently Blocked row or an Exceptions entry |

- **What it covers:** a DNS entry allows the base domain and everything below it (`abc.vod.pv-cdn.net` allows `pv-cdn.net`), a
  connection the remote address, a file entry that file, a cron entry that job.
- **Shared endings:** after an ending that many sites share, such as `co.uk`, `duckdns.org` or `github.io`, one more part of the name
  is kept: `login.shop.co.uk` allows `shop.co.uk`, not every `.co.uk` site.
- **What can't be allowed:** brute-force, router setting, port rule and critical `/etc` file alerts, a file matching a malware hash, and
  a failed or missing signature on IOCMON's own script or web page. Malware and signature alerts still come through for a file you
  allowed for 1 or 7 days because of another alert. A file set to **Always** is left out of the file watch completely.
- **1 day and 7 days** end by themselves, and the item is then checked normally again. Until then a match is still logged as Info
  ("Allowed by you until ..."), with no banner and no email.
- **Always** adds the item to its exception list.
- **Skynet:** allowing an address that Skynet blocks because of IOCMON's lists also puts it on Skynet's whitelist, so the site works
  again straight away. When 1 or 7 days end, the entry is removed and the block returns at once. Turning off **Always** removes the
  address from both lists and sends IOCMON's list to Skynet again, so it is blocked again within about 2 minutes. If Skynet is busy,
  IOCMON says so and tries again each cycle.
- Allowing never covers certificates (IOCMON doesn't inspect them), and Skynet blocks by address, not by site name.

### Reducing false positives

Use the exception that fits, rather than turning a watch off:

| What keeps alerting | Where to except it |
|---|---|
| A domain | [10.2](#102-dns-watch--tunneling-detection), item 3, or the Allowed switch |
| A whole folder | [10.4](#104-filesystem-integrity--cron-watch), item 5: the folder's name, wherever it appears in a watched folder |
| A file type | 10.4, item 6: the extension, such as `.log` |
| One file | 10.4, item 7: its full path |
| A cron job | 10.4, item 13: pick it from the list of current jobs |
| An address or range | [10.5](#105-network--system-watches), item 4 |
| A device that opens ports through UPnP, such as a game console | 10.5, item 5 |
| Too many alerts in general | [Quiet or Balanced Mode](#mode-of-operation-q-b-s) |

---

## The Configuration Menu

Press `c` on the main screen, or run `sh /jffs/scripts/iocmon.sh -setup`.

![The Configuration Menu](screenshots/iocmon-config-menu.png)

| Item | Purpose |
|---|---|
| [(Q) (B) (S)](#mode-of-operation-q-b-s) | Choose a Mode of Operation |
| [(1)](#1-3-and-4-storage-feed-refresh-and-scan) Select Feed Storage Location | Choose the drive again, for example after replacing it |
| [(2)](#2-feed-sources-reputation-api-keys-and-lookups) Select Feed Sources, Reputation, API Keys and Lookups | Turn threat lists on or off, enter keys, set up AbuseIPDB, look up an address or domain |
| (3) Force IoC Threat Feed Refresh | Download the lists now (same as `f`) |
| (4) Force Filesystem-Integrity Scan | Scan the watched files now (same as `i`) |
| [(5)](#5-otx-alienvault-threat-report) OTX AlienVault Threat Report | A report of the listed addresses your devices contacted, with lookup links |
| [(6)](#6-reset-to-default-settings) Reset IOCMON back to Default Settings | Erase your settings and start again |
| [(7)](#7-importexport-settings) Import/Export IOCMON Settings | Save your settings to a file, or load them |
| [(8)](#8-update-iocmon) Update IOCMON to Latest Version | Check for and install a newer version |
| [(9)](#9-optional-entware-components) Optional Entware Components | Install `screen`, `findutils`, `jq` and the required `timeout` |
| [(10)](#10-advanced-settings) Advanced Settings | Every watch, limit and exception list |
| [(11)](#11-uninstall-iocmon) Uninstall IOCMON | Remove IOCMON from the router |

### Mode of Operation (Q, B, S)

A mode sets the few settings that decide how much IOCMON tells you. The switch reads YES for the mode your settings match.
Pressing **Q**, **B** or **S** shows what would change and asks before applying it:

![What choosing Balanced Mode would change](screenshots/iocmon-mode-change.png)

| | Quiet | Balanced | Security Analyst |
|---|---|---|---|
| Banner | Critical alerts | Critical alerts | Every alert |
| Emails | One daily summary on days something was found; urgent findings right away | Critical alerts right away | Every alert right away |
| DNS watch and tunneling check | Off | Off | On |
| Permission-change watch, quarantine | Off | On | On |
| Skynet, if installed | Import on, high-confidence lists only | As you set it | As you set it |

- **Quiet** is for "set it and forget it". The urgent findings still emailed right away are a file matching known malware, IOCMON's
  own files failing their signature check, and a new or changed SSH key or startup script. With Skynet installed, Quiet also has it
  block the addresses on IOCMON's most reliable lists (Feodo Tracker, Spamhaus, ThreatFox and URLhaus). Installing Skynet later
  doesn't change your mode; press **Q** again to turn the blocking on.
- **Balanced** suits most people.
- **Security Analyst** turns every detection on. Expect more alerts to review.
- **Security Enthusiast Mode** has no key. It reads YES whenever your settings match none of the other three, as after changing one
  by hand. An install from before modes existed also starts here.

A mode only touches the settings in the table: lists, keys, exceptions and storage stay as they are. In Quiet, Skynet's import only
counts while it is on, so turning it off keeps you in Quiet, while sending all lists or Q-Feeds' list leaves it. Every change of mode
is written to the activity log with what changed.

### 1, 3 and 4: storage, feed refresh and scan

**(1)** runs the drive selection again. **(3)** downloads the threat lists now, and **(4)** scans the watched files now. On the main
screen, `f` and `i` do the same as (3) and (4). URLhaus is left out of (3) until [its own interval](#urlhaus-and-threatfox) is up,
because abuse.ch limits its downloads; the screen says so.

### 2: Feed Sources, Reputation, API Keys and Lookups

![Feed Sources, Reputation, API Keys and Lookups](screenshots/iocmon-feeds.png)

| Item | List | Key | Holds |
|---|---|---|---|
| (1) | **Feodo Tracker** | none | Botnet command servers |
| (2) | **Spamhaus DROP/EDROP** | none | Networks controlled by criminals |
| (3) | **[NetAPI Compromised Sites](#netapi-compromised-sites)** | none | Hacked or malicious sites and addresses |
| (4) to (6) | **[URLhaus](#urlhaus-and-threatfox)** | free | Sites and addresses that serve malware, and malware file hashes |
| (7) (8) | **[ThreatFox](#urlhaus-and-threatfox)** | free | Botnet servers, malware sites and file hashes |
| (10) to (12) | **[Q-Feeds](#q-feeds)** | free | Large, less selective lists of addresses and domains |
| (13) to (16) | **[Stamus New Domains](#stamus-newly-registered-domains)** | free | Newly registered domains that look like known brands |

Item (9) sets how often the lists refresh (every 4 hours by default); URLhaus (6), Q-Feeds (12) and Stamus (15) have their own
interval. A key field becomes active once its feed is on, and leaving the menu with a feed on but no key turns that feed off again.
Items (17) to (22) are the [AbuseIPDB reputation check](#abuseipdb-reputation-check), and (L) is the
[lookup](#l-look-up-an-address-or-domain).

An indicator on several lists shows all of them, for example `feodo,netapi`. Only Feodo Tracker is downloaded in JFFS-only mode.

#### NetAPI Compromised Sites

Two free lists of recently compromised hosts: about 140,000 domains for the DNS watch, and about 34,000 addresses and ranges for the
connection watch and, when its import is on, Skynet. No account is needed, so DNS watch has something to compare with from the start.
Many of these are ordinary sites that were hacked: a match means the site served something harmful recently, not that the whole site
is bad. If one you trust keeps alerting, mark it [Allowed](#allowing-a-trusted-item). Alerts read `netapi` with `compromised-site` or
`compromised-ip`.

#### URLhaus and ThreatFox

Both come from abuse.ch and need its free **Auth-Key**: create an account at auth.abuse.ch and copy the key. One key works for both;
when you turn on the second feed, IOCMON offers to reuse it.

- **URLhaus** is abuse.ch's full list, a zip file of about 15 MB. abuse.ch limits the download speed, so it can take a few minutes, and
  IOCMON's checks wait for it. The status line shows the size and time so far.
  - Press `s` to skip it and keep the previous list. If almost nothing arrives for 60 seconds, IOCMON closes the connection and tries
    once more.
  - abuse.ch allows 4 downloads a day for each account, shared by every router that uses it, so IOCMON downloads the list **every 8
    hours**, with the first feed refresh after that time. Refreshing the feeds yourself leaves it out until then. If two routers use
    keys from the same account, set item (6) to 12 on both.
  - If the limit is reached anyway, IOCMON writes a WARNING to its log, keeps the list it has, and doesn't ask again until the limit
    resets at 00:00 UTC.
  - It keeps each host that is still online, or that was added in the last 2 days. Domains go to the DNS watch; addresses go to the
    connection watch and Skynet's import.
  - Alerts name the threat, how many malware links the host serves, and its tags, for example
    `malware_download; 2 URL(s); tags: 32-bit elf`.
  - The hashes of the latest 1,000 malware files are added to the file scan, at every feed refresh.
- **ThreatFox** covers the last 3 days. Alerts name the malware family, the kind of threat, ThreatFox's confidence and its tags, for
  example `ExampleBot (botnet_cc; confidence: 75; tags: c2 ExampleBot)`. `jq` is optional.
- Alert emails link to the host, address or hash on the abuse.ch site.

If you upgraded from a version that used these feeds without a key, IOCMON turned them off once and wrote a WARNING to its log.

#### Q-Feeds

A few hundred thousand addresses and domains, for advanced users. The lists are less selective than the others and hold many older
addresses at shared hosts and cloud providers, so expect more false positives; turning it on asks you to confirm this. Create a free
Community account and token at tip.qfeeds.com, turn on item (10), then enter the token at item (11). The lists refresh once a day and
need the USB drive. Alerts read `qfeeds` with `osint-ip` or `osint-domain`.

#### Stamus newly registered domains

Phishing often uses a domain registered only days earlier. This feed gives DNS watch about 18,000 domains registered in the last 30
days that look like known brands. It is off by default, and needs DNS watch and the USB drive.

1. Request a free key from Stamus Networks. It lasts a year and can be renewed.
2. Turn on item (13), then enter the key at item (14): just the key, not the whole download address.
3. The first download comes with the next feed refresh; press `f` on the main screen to get it now.

- **A match is a warning sign, not proof.** Some ordinary new sites are listed too. A match on the domain, or anything below it, is a
  Warning: at the *Critical Only* level it is logged and appears in the daily summary, but raises no banner or email. If you know the
  site, mark it Allowed.
- **Also check entropy list (16)**, off by default: over a million domains from the last 14 days with long or random-looking names. Most
  are ordinary, so a match is only Info and stays out of the daily summary. When one device looks up 5 or more within 10 minutes,
  IOCMON raises one Warning, because malware that makes up domain names behaves that way. The list is a download of about 12 MB and
  takes about 40 MB on the USB drive.
- Alerts read `stamus-phishing`, `stamus-entropy` or `stamus-burst`. The feed count on the main screen covers the phishing list only.

#### AbuseIPDB reputation check

Optional. When an alert involves a public address, IOCMON asks AbuseIPDB what is known about it and adds the answer to the alert: the
score (0 to 100%), how many reports from how many people, the most common report categories, country, usage type, provider, domain, and
whether it is a Tor exit or whitelisted. This covers connection matches, DNS alerts and brute-force logins. It never stops an alert, but
a high score can raise a DNS match to Critical, and a whitelisted address lowers one to Info (see [Severity](#severity)).

Create a free account and API key at abuseipdb.com, turn on item (17), then enter the key at item (18). The free plan allows 1,000
lookups a day.

| Item | Setting |
|---|---|
| (19) Cache lifetime | How many hours a result is reused for the same address |
| (20) Report age window | How many days of reports each lookup covers |
| (21) Daily lookup ceiling | Keep this below your plan's limit |
| (22) Max lookups per scan cycle | The most lookups in a single check |

- **Where it appears:** the top of the main screen, the Reputation log (`u`), the detection log, the banner, alert emails and the web page.
- **DNS alerts:** AbuseIPDB only knows addresses, so IOCMON uses the address your DNS server already answered with. It never looks up a
  suspicious domain itself. That address comes from dnsmasq's log, or from the log of AdGuard Home, Technitium or a Pi-hole read by log
  file; Pi-hole's API doesn't report answers, so DNS alerts can't be checked there. When there was no public answer, the Reputation log
  says why the check was skipped.
- **Privacy:** only the public address behind an alert is sent. Addresses on your own network never are.
- **Limits:** if AbuseIPDB answers "rate limited" or refuses the key, lookups pause by themselves and the main screen says so.
- **Testing:** `t` on the main screen does one real lookup (from your daily quota) for the address it simulates. Everything it writes is
  marked as a test.

#### (L) Look up an address or domain

Type any IPv4 address or domain to see everything the downloaded lists hold about it. A pasted link, a port, or a safely written address
such as `hxxp://evil[.]com/path` is reduced to its host.

<details>
<summary>Show screenshot</summary>

![Looking up update-check.example](screenshots/iocmon-lookup.png)

</details>

| Section | Shows |
|---|---|
| **Feed Matches** | Every list that holds it, with the family, threat, confidence and tags. An address inside a listed range shows the range |
| **Related Listings** | Listed parent domains and up to 20 listed subdomains. DNS watch itself only alerts on the exact name, except for Stamus domains |
| **URLhaus and ThreatFox Records** | The full downloads, including links that are offline or older than DNS watch uses |
| **Local Alert History** | How often IOCMON alerted on it, with the newest five |
| **Exception Lists** | Whether an exception or the shared-hosting list covers it, which explains why it might not alert |
| **Lookup Links** | AlienVault OTX, URLhaus, ThreatFox and, for an address, AbuseIPDB |
| **AbuseIPDB Reputation** | A saved result, or one live lookup if you answer y |

Lists that are off or not downloaded yet aren't searched. The lists are IPv4 only.

### 5: OTX AlienVault Threat Report

Lists the threat-list addresses that devices on your network contacted, each with a ready-made link to AlienVault's free OTX lookup.

![The OTX AlienVault Threat Report](screenshots/iocmon-otx-report.png)

1. Choose a range: today, the last 7 or 30 days, all history, or your own dates. The report shows how many days of history the log holds.
2. Choose 10, 20 or 50 rows per page. Enter shows the next page, `a` shows the rest, `e` returns to the report's menu.

Item (6) on its menu sorts by **Frequency** (one row per address, most alerts first) or by **Date** (every alert, newest first), and is
remembered. The count is the number of alerts, not packets: repeat matches within 6 hours log once. The report covers connections your
devices made; traffic a listed address sends to your router isn't in it.

### 6: Reset to Default Settings

After a confirmation, erases your settings and restarts IOCMON, which takes you through the [first run](#2-first-run) again. This can't be
undone, so [export your settings](#7-importexport-settings) first if you might want them back.

### 7: Import/Export settings

- **Export** writes your settings to a `.ioc` file, by default `<router name>-config-export.ioc` on the USB drive. It asks whether to include
  your API keys, AdGuard Home logins, Pi-hole passwords and Technitium tokens. Leave them out if you plan to share the file.
- **Import** replaces your settings with the file's and restarts IOCMON.
  - A key or password the file doesn't hold never erases the one on this router. A feed that has no key in either place is turned off.
  - Your storage drive stays this router's own, watched folders on the old router's drive are changed to it, and a DNS log path set by hand
    goes back to auto-detect.
  - You can also import during the [first run](#2-first-run).

### 8: Update IOCMON

Shows your version and the published Stable and Beta versions, and installs one. `0` or `1` chooses the Stable or Beta track. An update that
fails its signature check isn't installed; see [IOCMON Authenticity and updates](#iocmon-authenticity-and-updates).

Other ways to update: the web page's **Install Update** button, automatically every night ([10.6](#106-general--script-behavior), items 5 to 7),
or through AMTM (Stable releases only).

### 9: Optional Entware Components

![Optional Entware Components](screenshots/iocmon-entware.png)

`screen` is needed to run IOCMON in the background and start it after a reboot. `jq` is needed to read AdGuard Home, Technitium, and Pi-hole
through its API.

### 10: Advanced Settings

Six screens. Items that depend on another setting are grayed out until that setting is on.

#### 10.1: Alerting & Notifications

![10.1 Alerting & Notifications](screenshots/iocmon-adv-alerting.png)

| Item | Setting |
|---|---|
| (1) (2) | Alert emails on or off, and the most to send per hour |
| (3) | The banner at the top or the bottom of the screen |
| (4) | The [alert level](#severity): *All Alerts* or *Critical Only* |
| (5) | The AbuseIPDB score that makes a DNS match Critical |
| (6) | Emails right away, or only in the daily summary (urgent findings still go right away) |
| (7) to (9) | The [daily summary](#the-daily-summary-email): on or off, also on days with nothing found, and its time |
| (10) | Items [Allowed](#allowing-a-trusted-item) for 1 or 7 days: view, change or end them |

The Mode of Operation sets items 4, 6 and 7.

#### 10.2: DNS Watch & Tunneling Detection

![10.2 DNS Watch & Tunneling Detection](screenshots/iocmon-adv-dns.png)

| Item | Setting |
|---|---|
| (1) | DNS watch: compare every lookup with the lists of bad domains |
| (2) | Where lookups are read from |
| (3) | Domain exceptions: never alerted |
| (4) | Shared-hosting domains: logged as Info |
| (5) to (7) | The tunneling check: many different names below one domain, or very long names |

The other items depend on the source, and keep their numbers:

| Source | Items | Needs |
|---|---|---|
| [dnsmasq](#dnsmasq), [NextDNS](#nextdns) | (8) to (11) | nothing |
| [AdGuard Home](#adguard-home) | (12) to (16) | its login, and `jq` |
| [Pi-hole v6](#pi-hole) | (17) to (23) | an app password and `jq`, or its log file |
| [Technitium](#technitium-dns-server) | (24) to (28) | an API token, a query log app, and `jq` |

With `auto`, IOCMON uses AdGuard Home when it answers DNS on the router, otherwise dnsmasq. Pi-hole and Technitium are never picked by
themselves. Lookups are compared without regard to upper or lower case, and each one is read once.

The tunneling check looks for behavior, not listed domains. It is off by default, because ordinary services can look the same; its alerts
are always Info.

##### DNS exceptions and shared-hosting domains

A domain on the **exceptions** list (3), and everything below it, never alerts. The **shared-hosting** list (4) comes filled with sites such as
github.com, amazonaws.com, google.com, youtube.com and steamcommunity.com. Threat lists name these because malware really is downloaded
from them, so a lookup of one is usually harmless. A match is kept in the log as Info instead of being hidden.

##### dnsmasq

Turning DNS watch on offers to turn on dnsmasq's query log; turning it off removes that line again and restarts dnsmasq. IOCMON finds the log
by itself, whether it is the normal syslog, a `log-facility=` file (as with Diversion) or a syslog-ng/scribe `dnsmasq.log`. If yours is
somewhere else, set its path at item 8.

- IOCMON remembers its place in the log and reads only what is new, so a very large log costs no more than a small one. When the log is
  rotated, the unread end of the old copy is read first. On the first run, at most the last 4 MB are read.
- **Force file-based logging (9)** has dnsmasq write its queries to a file on the USB drive, for the rare router where dnsmasq's lines never
  reach syslog. Items 10 and 11 set when that file is rotated and how many old copies are kept.

##### NextDNS

The NextDNS command-line client, installed on the router with `setup-router`, leaves dnsmasq answering your devices and forwards lookups to
NextDNS. So dnsmasq still sees every device's lookups, and *NextDNS*, `auto` and `dnsmasq` all read the same log. IOCMON notices the setup and
shows "forwarding to NextDNS". NextDNS's own query log isn't read. NextDNS rewrites `dnsmasq.postconf` when it is installed, set up again or
removed, which raises a Critical startup-script alert each time; acknowledge it when you made the change.

##### AdGuard Home

When AdGuard Home answers DNS on the router, dnsmasq never sees your devices' lookups. IOCMON then reads AdGuard Home's query log through its
API.

| Item | Setting |
|---|---|
| (12) | The login you use for AdGuard Home's web page. The menu shows whether it is connected; open the item to see why not |
| (13) | Its address, for example `http://192.168.50.1:3000`. `auto` reads it from `AdGuardHome.yaml` |
| (14) (15) | Login and address of a backup AdGuard Home (optional) |
| (16) | Also check lookups AdGuard Home already blocked, to hear when a device keeps trying a bad domain |

- AdGuard Home's query log must be on (Settings → DNS settings). If it anonymizes client addresses, alerts can't name the device.
- Without a login, DNS watch is skipped with a yellow warning, and everything else keeps running.
- The **backup** is read only while the primary can't be. IOCMON continues from the last lookup it checked, and the main screen and web page show
  the backup in yellow. It follows whether the primary's API answers, not a shared (Keepalived) address: if that address moves while the
  primary still answers, lookups the backup answers aren't seen.
- If more than 10,000 lookups arrive between two checks, a WARNING says older ones were skipped (raise `aghmaxpages` in `iocmon.cfg`).
- For an AdGuard Home that isn't on the router, set item 2 to AdGuard Home.

##### Pi-hole

Pi-hole **v6** is supported, on another machine or on the router (the Entware port). v5 isn't; IOCMON says so if it finds one.

| Item | Setting |
|---|---|
| (17) | Read through the *API* (needs `jq`) or from its *log file*. The log file also gives AbuseIPDB the answered addresses |
| (18) | API address, for example `https://192.168.50.5`, or the log file's path. `auto` finds a Pi-hole on the router |
| (19) | Password. Use an **app password** (Pi-hole: Settings → Web interface / API, Expert mode): it works with two-factor login and can be revoked |
| (20) to (22) | The same three for a backup Pi-hole, read every cycle alongside the primary |
| (23) | Also check lookups Pi-hole already blocked |

- The Entware port has its query log off by default to spare the drive. IOCMON doesn't change that; use the API instead.
- IOCMON reuses one session per Pi-hole, also after a reboot, so it doesn't use up Pi-hole's limited API sessions.

##### Technitium DNS Server

Read through its API, on another machine or in Docker.

| Item | Setting |
|---|---|
| (24) | The address of its web console, for example `http://192.168.50.5:5380`, or port 53443 for HTTPS |
| (25) | An API token (web console: user menu → *Create API Token*). A user with only **Logs: View** permission is enough |
| (26) (27) | Address and token of a backup server, read every cycle alongside the primary |
| (28) | Also check lookups Technitium already blocked |

Technitium needs a query log app, such as **Query Logs (Sqlite)** from its App Store. IOCMON finds it by itself.

##### For AdGuard Home, Pi-hole and Technitium

- The first check starts from now, so old history doesn't alert. Later checks read everything since the last one, including lookups made while
  IOCMON was stopped.
- **If Pi-hole or Technitium only sees the router**, because the router's dnsmasq forwards lookups to it, alerts can't name the device. IOCMON logs one
  WARNING. Use `dnsmasq` as the source, or have DHCP give your devices the DNS server's own address.
- Logins, passwords and tokens are kept in `iocmon.cfg`, readable by root only. They are base64-encoded, which hides them from a glance but
  isn't encryption. They are never put on a command line, and exports leave them out when you answer "no".

#### 10.3: Brute-Force Login Detection

![10.3 Brute-Force Login Detection](screenshots/iocmon-adv-bruteforce.png)

Two checks on failed SSH and router web logins: a **burst** (item 2, many failures from one address in one check) and a **sustained** attempt
(items 3 and 4, a slow run over many hours that stays under the burst limit). The sustained alert repeats at most every 6 hours, and only when that
address fails again.

#### 10.4: Filesystem Integrity & Cron Watch

![10.4 Filesystem Integrity & Cron Watch](screenshots/iocmon-adv-filesystem.png)

| Item | Setting |
|---|---|
| (1) (2) | How often to scan, and the scan on or off |
| (3) | Alert on every modification of a critical file, or only when its content changed |
| (4) | The folders to watch, subfolders included |
| (5) to (7) | Folder names, file extensions and single files to leave out |
| (8) | The largest file to compare with the malware hashes |
| (9) | Quarantine a file that matches a malware hash |
| (10) (11) | Alert on deleted critical files, and on added write or execute permission |
| (12) (13) | Alert on new cron jobs, and the jobs excepted from that |
| (14) (15) | Always watch critical `/etc` files (accounts, login, certificates, VPN secrets), and which ones |

The critical files are SSH keys, startup scripts and `*.conf.add` files. In content mode (3), the first change to a critical file always alerts, even when
no content was recorded for it yet. The first new cron job or port rule alerts even when there were none before, and rules that disappear for a moment
while the firewall restarts don't alert when they come back.

**Cron exceptions (13):** `a` picks a job from the list of current ones, `b` adds them all, so you can then delete the ones you want watched, and
`c` clears the list. An excepted job stays excepted when its schedule changes.

<details>
<summary>Show screenshot</summary>

![Picking a cron job to except](screenshots/iocmon-cron-exceptions.png)

</details>

#### 10.5: Network & System Watches

![10.5 Network & System Watches](screenshots/iocmon-adv-network.png)

| Item | Setting |
|---|---|
| (1) | Compare active connections with the lists of bad addresses |
| (2) | Watch security-relevant router settings |
| (3) | Alert on new port-forward, DMZ and UPnP rules |
| (4) | [Address exceptions](#address-exceptions-item-4) |
| (5) | [UPnP exceptions](#upnp-exceptions-item-5) |
| (6) | [Skynet import settings](#skynet-import-item-6) |
| (7) | [Recently Blocked](#recently-blocked) |

**Router settings:** every change is logged with the old and new value. Only the first change in 6 hours also alerts. `wan0_dns` holds the DNS servers in
use right now, which the firmware rewrites when the WAN reconnects, so it can change without anyone editing a setting.

##### Address exceptions (item 4)

Single addresses (`204.44.63.22`) or ranges (`204.44.0.0/16`) that never alert, each with an optional note of up to
64 characters (when you edit an entry, `-` removes its note). Skynet's import honors them too: an
excepted address inside a listed range is cut out, and the rest of the range stays blocked.

<details>
<summary>Show screenshot</summary>

![IP/CIDR Exceptions](screenshots/iocmon-ip-exceptions.png)

</details>

##### UPnP exceptions (item 5)

For a device you trust to open ports by itself, such as a game console.

<details>
<summary>Show screenshot</summary>

![UPnP Exceptions](screenshots/iocmon-upnp-exceptions.png)

</details>

- `p` picks from the UPnP rules open now (start the game or app first). `a` picks from the devices the router knows, or takes an address, then a
  port, a range such as `9300-9310`, or Enter for any port.
- The device is recognized by its **address** (only use this with a DHCP reservation) or by its **MAC**, which follows it to a new address but stops
  matching if the device uses random MAC addresses.
- Only UPnP rules are covered. A manual port forward to the same device still alerts, and a covered rule is logged as INFO.
- Ports for remote access and file sharing (such as 22, 23, 445, 3389 and 5900) still alert, unless an entry names that one port.
- The port compared is the one on the device, which can differ from the one opened to the internet.

##### Skynet import (item 6)

With the Skynet firewall installed, IOCMON can keep its addresses on Skynet's ban list, so listed addresses are blocked and not just reported.

<details>
<summary>Show screenshot</summary>

![Skynet Firewall Import Integration](screenshots/iocmon-skynet.png)

</details>

| Item | Setting |
|---|---|
| (1) | The import on or off. Turning it off removes IOCMON's entries from Skynet first |
| (2) | Also send Q-Feeds' larger list |
| (3) (4) | Import now, or remove IOCMON's entries now |
| (5) | **All** lists, or **High-confidence only** (Feodo Tracker, Spamhaus, ThreatFox, URLhaus), which blocks fewer legitimate sites |

- The list is sent again after a feed refresh when it changed. This normally takes one to three minutes.
- If Skynet is busy, IOCMON tries again after 30 and after a further 60 seconds. If that fails too, a WARNING quotes Skynet's last message, and the full
  output is kept in `iocmon.d/state/skynet_import.log` on the drive.
- An import that hasn't finished after 15 minutes is stopped, so a stuck Skynet can't stop IOCMON. Check it with
  `sh /jffs/scripts/firewall debug info`.
- Until an import succeeds, the previous bans stay in force.
- Without Skynet, the screen says it was not found and the import can't be turned on.

##### Recently Blocked

Connections Skynet blocked in the last 7 days because of IOCMON's lists, with the device, port, list and, when IOCMON saw the lookup, the site's name.
Type a row's number to [allow](#allowing-a-trusted-item) a site you trust; it works again straight away. Also opens with `m` then `s` on the
main screen.

![Recently Blocked by IOCMON's Lists](screenshots/iocmon-skynet-blocked.png)

#### 10.6: General / Script Behavior

![10.6 General / Script Behavior](screenshots/iocmon-adv-general.png)

| Item | Setting |
|---|---|
| (1) | Seconds between checks |
| (2) | How many rows a log holds before it is [rotated](#logs-and-their-rotation) |
| (3) | Keep the activity log on JFFS or on the USB drive, which spares the router's flash. Your existing log moves with it |
| (4) | Start IOCMON after a reboot |
| (5) to (7) | Check for updates daily, at what time, and whether to install them |
| (8) | The Stable or Beta track |
| (9) | [The web page](#the-web-page) |

### 11: Uninstall IOCMON

Removes the script, its cron jobs and hooks, the background session, the web page and the shell shortcut. A second question asks whether to also
remove IOCMON's data from the USB drive. This can't be undone.

---

## The web page

Turn on the **IOCMON** tab in [10.6](#106-general--script-behavior), item 9. It appears under **Addons** in the router's web interface (firmware
386.1 or later) and needs the router's login. No API keys, passwords or settings are published to it. Turning it on edits `services-start` and
`service-event`, so expect one startup-script alert for each at the next file scan.

The page updates after each monitor cycle. If updates stop it shows **MONITOR NOT RESPONDING**, which can also mean that the monitor is paused,
open in a menu, or busy with a long download.

![An alert on the web page](screenshots/iocmon-web-alert.png)

### Buttons

| Button | Action |
|---|---|
| **Threat View** | The live [world map](#threat-view) |
| **Update Feeds**, **Scan Filesystem** | The same as `f` and `i` on the main screen |
| **Simulate Detection** | The same as `t`. It sends a real alert email if email is on |
| **Check for Update** | Looks for a new version. The page also does this when opened, at most every 6 hours |
| **Install Update** | Shown when a newer version is on your track. The monitor restarts at its next cycle and the page reloads |
| **Start Monitor** | Shown when the monitor looks down. Needs Entware's `screen` |
| **Acknowledge** | In the red banner; the same as `a` |

One job runs at a time, and its progress and result show below the buttons.

### Logs

![The activity chart and the logs](screenshots/iocmon-web-logs.png)

- The chart shows the alerts of the last 14 days by kind, and the logs hold the same 14 days. **Full History** loads up to 20,000 rows of the
  selected log for 30 minutes.
- Search and filter by kind and severity. *Allowed only* in the kind filter shows the rows whose item is allowed.
- The **Allowed** switch marks a row's item [Allowed](#allowing-a-trusted-item). It reads *Off*, the time left in amber, or *Always* in green. For a
  startup script, SSH or `.conf.add` file, a red warning says IOCMON will no longer report changes to it.
- **Download CSV** saves every row that matches the search and filters, not just the current page. Times are the router's local time. A cell that
  starts with `=`, `+`, `-` or `@` gets a leading `'`, because names in these logs can be chosen by an attacker.
- **Clear Log** erases the selected log on the router, with its rotated copies, after a confirmation. It is the same as `r`.

### Exceptions and Recently Blocked

![The Recently Blocked and Exceptions panels](screenshots/iocmon-web-exceptions.png)

**Recently Blocked** shows while the Skynet import is on, and lists the same connections as [10.5, item 7](#recently-blocked). **Exceptions** is
closed at first; **Show** opens it, and your browser remembers that. Its four tabs hold the allowed domains, addresses (with their notes), files and
cron jobs. Click a switch to change how long an item is allowed, or to stop allowing it.

The page never sends an item itself to the router, only a short code that IOCMON looks up in its own logs and lists, so text in a log can't be turned
into a command.

### Threat View

A live world map of your router's connections, sampled every 5 seconds.

![Threat View, expanded to the whole browser window](screenshots/iocmon-web-threatview-full.png)

<details>
<summary>Show screenshot: Threat View inside the router's page</summary>

![Threat View inside the router's page](screenshots/iocmon-web-threatview.png)

</details>

| On the map | Means |
|---|---|
| **Red**, thicker | An address from an unacknowledged Critical alert. Its arc stays until you press Acknowledge |
| **Yellow** | The same for a Warning |
| **Grey-blue** | All other connections |
| **Dashed**, dimmer | Blocked, by the router's firewall or by Skynet |
| Dotted line | The boundary between day and night |

**Counters**, as new connections per minute (hover over one for details):

- **Allowed In** counts only connections that started on the internet and were let in, such as port forwards, UPnP or a VPN server. Without those,
  0 to 2 a minute is normal.
- **DNS Lookups** has its own counter, because every lookup to an outside server is a new connection. A router that resolves names itself (Unbound,
  for example) can make thousands a minute.
- **Blocked Out** and **Skynet Drops** read "Not installed" without Skynet. Everything else works the same.

**Tabs:**

- **Live Feed** lists each connection, flagged ones first. Its Result reads *ALLOWED* (it went through), *FIREWALL* (the router's own firewall
  dropped it) or *SKYNET* (Skynet dropped it).
- **Top Countries** covers the last 15 minutes.
- **Replay** plays the last 15 minutes back at 1x, 4x or 16x.

**Using it:**

- Click a dot on the map or a row to see that country's addresses, with lookup links.
- DNS lookups are hidden until you tick their filter, unless the address is flagged.
- **Expand** fills the browser window; **FEED** and **HIDE** open and close the panel over the map. **Fullscreen** fills the screen, and **Shrink** or
  Esc returns.
- Your location is the middle of your WAN address's country. **change** sets an exact one, kept only in that browser.

The router collects this only while the view is open. It adds one firewall rule per WAN interface and one address set, and removes them 2 minutes
after you close it. The countries come from IPLocate.io's free database (IP address data powered by IPLocate.io, CC BY-SA 4.0), a 9 MB file that
IOCMON downloads to the USB drive once a month; no account is needed. A server that a company runs abroad can still show under the company's
country. The first table is built in the cycle after you turn the web page on, and until then no arcs are drawn. IPv4 only. The map is from
Natural Earth.

---

## IOCMON Authenticity and updates

Each release of `iocmon.sh` and `iocmon.asp` carries a digital signature made with the author's private key. IOCMON checks it with the public key
inside the copy you already run, using the router's own `openssl`. The main screen and web page show the result:

| Word | Meaning |
|---|---|
| `ok` (green) | The file is exactly as the author released it |
| `invalid` (red) | It was changed after release |
| `unsigned` (red) | It has no signature, for example a fork |
| `restored` (red) | Since IOCMON last started, an altered script was found and replaced with the last verified copy |
| `unchecked` (yellow) | The router can't check it, for example because it has no `openssl` |
| `no key` / `off` (gray) | A copy from before signing began, or the web page is off |

- **`invalid` and `unsigned`** show a red AUTHENTICITY WARNING that can't be acknowledged, and raise one Critical alert and email. It goes away once a
  correctly signed copy is installed.
- **An altered script is put back.** If the installed `iocmon.sh` was changed, IOCMON replaces it with the last verified copy and restarts, so **any
  edits to the file are undone**. A banner says when; acknowledging it leaves `[restored]` showing until IOCMON is stopped and started again. A copy
  with no signature at all isn't replaced.
- **Methods** names the signatures that were checked, for example `ML-DSA-87 + ECDSA P-384`: an ordinary one, and a post-quantum one built to
  resist future quantum computers. The post-quantum one needs OpenSSL 3.5 or later on the router. Where it can be checked, both must match; with an
  older `openssl` only the ordinary one is checked, and the line says so.

**Updates are checked before they run.** A download is installed only when:

- its signature matches a key the installed copy trusts. A download without a signature, or one this router can't check, is refused too;
- it was signed as that file (`iocmon.sh` or `iocmon.asp`);
- it isn't older than the installed version, unless you chose to go back to it in Configuration Menu (8).

| How you update | What happens to a refused copy |
|---|---|
| Configuration Menu (8), **Install Update**, nightly update | It is deleted and your version stays. The screen, page and log say why |
| AMTM | The last verified copy is put back. AMTM only installs Stable releases: with IOCMON on the Beta track, your copy stays and AMTM's screen says why |
| Copying a file over `iocmon.sh` yourself | A copy whose signature doesn't match is replaced with the last verified one. A copy with no signature, or one this router can't check, is used, with the warning above |
| The web page | The old page stays |

- A router without `openssl` can't check a download, so it can't update itself. Copy releases from GitHub by hand.
- A release signed before the file name was part of the signature can't be downloaded either; install it by hand if you need it.
- The key's fingerprint is published on the IOCMON GitHub page. A copy changed on purpose could remove its own warning, so the check that counts is
  the one your installed copy makes before a new one runs.

---

## Reference

### Commands

Start each with `sh /jffs/scripts/iocmon.sh`:

| Option | Does |
|---|---|
| *(none)* | Runs the monitor in this window |
| `-screen` | Opens the background session, or starts one after a short countdown. Add `-now` to skip the countdown |
| `-setup` | Opens the Configuration Menu |
| `-email` | Sends a test email |
| `-updatefeeds` | Refreshes the threat lists if they are due (used by cron) |
| `-fsintegrity` | Scans the watched files if a scan is due (used by cron) |
| `-summary` | Sends the daily summary if it is due (used by cron) |
| `-h` | Lists the options |

### Logs and their rotation

When a log reaches the number of rows in [10.6](#106-general--script-behavior), item 2 (2000 by default, 0 = never), it moves to `.1`, the previous
`.1` moves to `.2`, and a new log starts, so up to three times that many rows are kept. Logs are never rewritten in place, so a tool that follows one,
such as syslog-ng, never gets the same lines twice. IOCMON's own screens, the OTX report and the web page read the rotated copies too, and `r` clears
them with the log.

### Files

| Where | What |
|---|---|
| `/jffs/scripts/iocmon.sh` | The script |
| `/jffs/addons/iocmon.d/` | Settings (`iocmon.cfg`), the activity log (`iocmon.log`), the web page and the last verified copy of the script |
| `/tmp/mnt/<drive>/iocmon.d/feeds/` | The downloaded threat lists |
| `/tmp/mnt/<drive>/iocmon.d/state/` | Detection history, the other logs, and the file scan's records |

IOCMON also adds tagged lines to `services-start` (cron, web page), `post-mount` (start after a reboot), `service-event` (the web page's buttons),
`profile.add` (the `iocmon` shortcut) and `dnsmasq.conf.add` (the DNS query log). Uninstalling removes them.

### Support and Discussion Forum

Full support of this script is available on SNB Forums: 
https://www.snbforums.com/threads/97925/
