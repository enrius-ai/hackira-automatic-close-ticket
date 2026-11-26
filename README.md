# Hackira Integration: Automatic Closing of Tickets for Deactivated Assets

**Hackira Integration** is a small local middleware between **Hackuity** and **Jira**, packaged as a single Python file (`hy_jira_bridge.py`). Its main purpose is to find the Jira tickets linked to findings on deactivated assets in Hackuity and close them automatically.

It can run in two ways:

- **Web UI**: a local web page to set up credentials, explore both APIs, push findings to Jira, and close Jira tickets linked to deactivated findings.
- **Headless mode**: the same deactivated-findings workflow from the command line, ready for a daily cron job or scheduled task.

> [!NOTE]
> Requires **Python 3.8+** and the standard library only. Nothing to install.

## Contents

- [Features](#features)
- [Files](#files)
- [Quick start (Web UI)](#quick-start-web-ui)
- [Credentials](#credentials)
- [Deactivated findings workflow](#deactivated-findings-workflow)
- [Exports](#exports)
- [Headless mode and scheduling](#headless-mode-and-scheduling)
- [How it works](#how-it-works)
- [Security](#security)
- [Troubleshooting](#troubleshooting)

## Features

| Feature | Description |
| --- | --- |
| Connection setup | Enter Hackuity and Jira credentials, test each connection |
| Deactivated findings → close Jira tickets | Scan deactivated findings, list their linked tickets with live Jira status, dry run, then close |
| Remove ticket link in Hackuity after closing | Optional: once a ticket is closed in Jira, delete its link to the findings / asset in Hackuity |
| Filters | Deactivated (always on), Finding status (default **Open**), Finding ignored (default **False**), optional text filter, optional extra Hackuity criteria (JSON) |
| Exports | CSV and JSON for every scan and every close / dry run, kept in dated folders |
| Findings → Jira issues | Search Hackuity findings and create Jira issues for the selected ones |
| API consoles | Call any Hackuity or Jira endpoint (any method, JSON body) |
| Headless mode | Same scan, export and close workflow without the UI, for cron or Task Scheduler |

## Files

| File | Purpose |
| --- | --- |
| `hy_jira_bridge.py` | The application (UI + headless mode) |
| `bridge_config.example.json` | Template configuration for headless mode |
| `exports/` | Created automatically; one sub-folder per scan |

## Quick start (Web UI)

```bash
python3 hy_jira_bridge.py                    # opens http://127.0.0.1:8787
python3 hy_jira_bridge.py --port 9000 --no-browser
python3 hy_jira_bridge.py --export-dir /path/to/exports
```

1. Fill in the **Hackuity** card, click **Save**, then **Test connection**. You should see `Connected ✔`.
2. Fill in the **Jira** card, click **Save**, then **Test connection**.
3. Use the **Deactivated findings → close Jira tickets** card (see below).

The page title and header show **Hackira Integration: Automatic Closing of Tickets for Deactivated Assets**, and the terminal prints `Hackira Integration running on http://127.0.0.1:8787`.

Stop the app with `Ctrl+C`. Credentials entered in the UI are forgotten when the app stops.

## Credentials

### Hackuity

| Field | Where to find it |
| --- | --- |
| Corporate base endpoint | Hackuity platform information menu, for example `https://<id>-corporate.<env>.hackuity.io` |
| Namespace | Your namespace, for example `N123456789012` |
| API key | Hackuity **Settings → API Keys**. Paste it **exactly as shown** |

The app sends `Authorization: Basic <key>`. Keys shown by Hackuity are already `base64("<namespace>:<secret>")` and are used as is. A raw secret is encoded with the namespace automatically. If the Namespace field is empty, it is read from the key.

### Jira

| Deployment | Auth type | Fields |
| --- | --- | --- |
| Jira Cloud | `basic` | Base URL (`https://yourcompany.atlassian.net`), account email, API token (from id.atlassian.com → Security → API tokens) |
| Jira Data Center / Server | `bearer` | Base URL, Personal Access Token |

The account needs permission to browse, comment on, and transition the tickets.

## Deactivated findings workflow

This workflow is the **Deactivated findings → close Jira tickets** card of the UI, and the `--headless` mode.

> [!IMPORTANT]
> Please note that if the asset(s) is re-activated, associated findings will be activated and added back to active Remediation Groups which new tickets may be opened.

"Deactivated" findings are findings whose asset is deactivated in Hackuity.

### 1. Scan

Searches Hackuity with:

| Filter | API field | Default |
| --- | --- | --- |
| Deactivated | `findingStatusDeactivated: true` | always on |
| Finding status | `findingStatusStates` | `["OPEN"]` |
| Finding ignored | `findingStatusIgnored` | `false` |
| Text filter | applied locally on each finding's JSON | empty (all) |
| Extra criteria | merged into the search body, for example `{"assetPrimaryTypes":["CONTAINER_IMAGE"]}` | empty |
| Max findings to scan | stops after N findings (`0` = all) | `0` |

The scan walks every page (1,000 findings per page, the API maximum) and collects every ticket linked to each finding, directly, through its asset, or through a perimeter. It then reads each ticket's current status in Jira. Progress is printed in the terminal.

The result shows the total number of matching findings, the number scanned, and the linked tickets. Tickets still open in Jira are pre-selected. The **Linked via** column tells whether a ticket is attached to the finding, its asset, or a perimeter.

> [!TIP]
> For large platforms, run a first scan with **Max findings to scan** set to `1000` to check the results, then set it back to `0`.

### 2. Dry run

For each selected ticket, shows the Jira transition that would be applied and, if **Remove ticket link in Hackuity after closing** is checked, the number of links that would be removed. Nothing is changed.

### 3. Close selected tickets

Adds an optional comment, then applies the transition:

- **Transition name** set: that transition is used (for example `Done` or `Close Issue`).
- **Transition name** empty: the first transition leading to a "Done"-category status is used.
- No suitable transition: the ticket is skipped and the available transitions are listed.
- Ticket already in a "Done"-category status: nothing is changed in Jira (reported as `already closed in Jira`).

> [!IMPORTANT]
> If the Hackuity Jira connector runs a two-way sync, closing a ticket can change the sub-status of the linked findings in Hackuity. Tickets linked through an asset or a perimeter can also cover findings that are still active: review the **Linked via** column before closing.

### 4. Remove ticket link in Hackuity after closing (optional)

The Hackuity connector sync does not process deactivated findings, so links to tickets closed by this app stay in Hackuity. When **Remove ticket link in Hackuity after closing** is checked (or `--remove-links` is used in headless mode), the app deletes these links after closing:

- Only for tickets that are closed, or already closed, in Jira. If closing fails, the link is kept.
- Each link is identified by its `issueMappingId`, collected during the scan (see the `issue_mapping_ids` column of `linked_tickets.csv`).
- Call used: `DELETE /api/v1/namespaces/{ns}/projectManagerIssueMappings/{issueMappingId}`. It returns `200` (removed) or `202` (accepted, processed asynchronously).
- To clean up tickets that are already closed in Jira but still linked, select them in the ticket list (they are not pre-selected) and run the close step with the option checked.

> [!WARNING]
> This endpoint exists in the Hackuity API but is **not part of the public API reference**. Confirm with the Hackuity product / API team before using it in production, and test it on one ticket first.

> [!NOTE]
> Removing a link is not the same as the connector's **unlink** option (`unlinkTicket` in the enhanced sync status mapping), which controls whether a closed ticket is reopened or a new ticket is created when a vulnerability resurfaces. This app does not change that setting.

## Exports

Each scan creates `exports/scan_YYYYMMDD_HHMMSS/` next to the script (or under `--export-dir`). In the UI, download links appear after the scan.

| File | Content |
| --- | --- |
| `linked_tickets.csv` | ticket, Jira status, is\_done, summary, linked\_via, nb\_findings, issue\_mapping\_ids, url |
| `deactivated_findings.csv` | every scanned finding: id, name, asset, sub-state, tickets |
| `scan_result.json` | totals, criteria used, full ticket list |
| `close_dry_run.csv` | result of the last dry run: ticket, jira\_result, hackuity\_link\_removal, detail |
| `close_log.csv` | result of the last real close: ticket, jira\_result, hackuity\_link\_removal, detail |

The UI shows at most 5,000 findings on screen. The CSV always contains all of them.

## Headless mode and scheduling

### Configuration

Copy the template and fill it in:

```bash
cp bridge_config.example.json bridge_config.json
chmod 600 bridge_config.json
```

```json
{
  "hackuity": { "baseUrl": "https://<id>-corporate.<env>.hackuity.io", "namespace": "N123456789012", "apiKey": "..." },
  "jira":     { "baseUrl": "https://yourcompany.atlassian.net", "authType": "basic", "email": "you@company.com", "token": "..." },
  "scan":     { "states": ["OPEN"], "ignored": false, "textFilter": "", "extraCriteria": {}, "maxFindings": 0 },
  "close":    { "transitionName": "", "comment": "Closed automatically: the related Hackuity asset is deactivated." }
}
```

Environment variables override the file, so secrets can stay out of it:

| Variable | Overrides |
| --- | --- |
| `HY_BASE_URL`, `HY_NAMESPACE`, `HY_API_KEY` | `hackuity.*` |
| `JIRA_BASE_URL`, `JIRA_EMAIL`, `JIRA_TOKEN`, `JIRA_AUTH_TYPE` | `jira.*` |

### Commands

```bash
# Scan + export only
python3 hy_jira_bridge.py --headless --config bridge_config.json

# Scan + export + dry run of the closing (no change in Jira)
python3 hy_jira_bridge.py --headless --config bridge_config.json --close

# Scan + export + really close tickets still open in Jira
python3 hy_jira_bridge.py --headless --config bridge_config.json --close --apply

# Same, and remove the ticket links in Hackuity after closing
python3 hy_jira_bridge.py --headless --config bridge_config.json --close --apply --remove-links
```

| Option | Meaning |
| --- | --- |
| `--headless` | Run without UI |
| `--config FILE` | JSON configuration |
| `--close` | Process tickets still open in Jira (dry run unless `--apply`) |
| `--apply` | Really close the tickets |
| `--remove-links` | With `--close`: remove the ticket links in Hackuity after closing (dry run unless `--apply`) |
| `--export-dir DIR` | Where exports are written |

Without `--remove-links`, only tickets whose Jira status is not in the "Done" category are processed. With `--remove-links`, tickets already closed in Jira but still linked in Hackuity are processed too (their links are removed). Exit codes: `0` success, `1` Hackuity error, or at least one ticket failed to close or have its link removed, `2` missing configuration.

### Daily schedule

Linux / macOS (`crontab -e`), every day at 02:00:

```
0 2 * * * cd /opt/hackira && /usr/bin/python3 hy_jira_bridge.py --headless --config bridge_config.json --close --apply >> bridge.log 2>&1
```

Windows Task Scheduler: create a daily task with program `python.exe`, arguments `hy_jira_bridge.py --headless --config bridge_config.json --close --apply`, and **Start in** set to the script folder.

> [!TIP]
> Run a few days with `--close` but without `--apply`, check `close_dry_run.csv`, then switch to `--apply`.

The machine must be on at the scheduled time and able to reach both Hackuity and Jira. An always-on server or VM is recommended.

## How it works

Browsers block direct calls from a web page to the Hackuity and Jira APIs (CORS). The script therefore runs a small local server on `127.0.0.1` that serves the UI and relays the API calls server-side.

Main API calls:

| Purpose | Call |
| --- | --- |
| Test Hackuity | `GET /api/v1/echo/user` |
| Search findings | `POST /api/v1/namespaces/{ns}/search/findings` (paged with `pageToken`, results in `searchFindings`) |
| Test Jira | `GET /rest/api/2/myself` |
| Read ticket status | `GET /rest/api/2/issue/{key}?fields=status,summary` |
| List transitions | `GET /rest/api/2/issue/{key}/transitions` |
| Comment | `POST /rest/api/2/issue/{key}/comment` |
| Close | `POST /rest/api/2/issue/{key}/transitions` |
| Create issue | `POST /rest/api/2/issue` |
| Remove ticket link in Hackuity (optional) | `DELETE /api/v1/namespaces/{ns}/projectManagerIssueMappings/{issueMappingId}` (not in the public API reference) |

In the Hackuity API console, `{ns}` in a path is replaced by your namespace.

## Security

- The server listens on `127.0.0.1` only.
- Credentials entered in the UI stay in memory only. They are never written to disk or sent back to the browser.
- In headless mode, protect `bridge_config.json` (`chmod 600`) or use environment variables.
- Keep **Verify TLS certificate** checked, except for on-premise instances with self-signed certificates.
- Never share API keys or tokens in chat, tickets or email. Revoke and recreate any key that was exposed.

## Troubleshooting

| Symptom | Likely cause and fix |
| --- | --- |
| Hackuity `401 Unknown userKey` | Wrong key, or wrong namespace for that key. Paste the key exactly as shown in Hackuity |
| Jira `401` | Wrong email/token pair, or wrong auth type (Cloud = `basic`, Data Center = `bearer`) |
| Jira `403` / `404` on a ticket | The Jira account cannot see or edit that project |
| Scan returns 0 findings | Check the totals line and the debug line shown in red, then the filters (status, ignored) |
| `no 'done' transition available` | The workflow needs another transition: set **Transition name** using the listed names |
| Ticket creation fails | The Jira project requires extra fields; the error message lists them |
| `no issueMappingId found` | The search results did not include a link ID for this ticket; the link cannot be removed by the app |
| Link removal `FAILED HTTP 403` | The Hackuity API key's user lacks the rights to manage ticketing links |
| Scan is slow | Large result sets take about one request per 1,000 findings; use **Max findings to scan** for tests |
