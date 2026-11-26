#!/usr/bin/env python3
"""
Hackira Integration: Automatic Closing of Tickets for Deactivated Assets
------------------------------------------------------------------------
Local middleware between Hackuity and Jira.
Single-file app, Python 3.8+ standard library only (nothing to install).

    python3 hy_jira_bridge.py            # opens http://127.0.0.1:8787
    python3 hy_jira_bridge.py --port 9000 --no-browser
    python3 hy_jira_bridge.py --headless --config bridge_config.json --close          # cron, dry run
    python3 hy_jira_bridge.py --headless --config bridge_config.json --close --apply  # cron, closes tickets
    python3 hy_jira_bridge.py --headless --config bridge_config.json --close --apply --remove-links

Why a local server and not a plain HTML file?
Browsers block direct calls from a web page to the Hackuity and Jira APIs (CORS).
This script serves the HTML UI *and* relays the API calls server-side, so the
browser only ever talks to 127.0.0.1.

Credentials are kept in memory only (never written to disk) and the server
listens on 127.0.0.1 only.
"""
import argparse, base64, csv, datetime, json, os, ssl, sys, threading, urllib.error, urllib.parse, urllib.request, webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

STATE = {"hackuity": {}, "jira": {}}
LAST_EXPORT = {}  # kind -> file path of the latest scan export
EXPORT_ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "exports")
TIMEOUT = 60


# ----------------------------------------------------------------- API clients
def _http(method, url, headers, body=None, verify=True):
    data = None
    if body is not None and body != "":
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        headers = {**headers, "Content-Type": "application/json"}
    req = urllib.request.Request(url, data=data, method=method.upper(),
                                 headers={"Accept": "application/json",
                                          "User-Agent": "hackira-integration/1.0", **headers})
    ctx = None if verify else ssl._create_unverified_context()
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT, context=ctx) as r:
            raw, status = r.read(), r.status
    except urllib.error.HTTPError as e:
        raw, status = e.read(), e.code
    except Exception as e:  # network / DNS / TLS errors
        return {"status": 0, "data": f"{type(e).__name__}: {e}"}
    try:
        payload = json.loads(raw) if raw else None
    except ValueError:
        payload = raw.decode(errors="replace")
    return {"status": status, "data": payload}


def hackuity_token(c):
    """Hackuity auth header is: Basic base64("<namespace>:<secret>").
    The key shown in the Hackuity UI is usually ALREADY that base64 string, so use it
    as-is when it decodes to "<namespace>:..."; otherwise encode namespace:secret."""
    key = c["apiKey"].strip()
    if key.lower().startswith("basic "):
        key = key[6:].strip()
    try:
        decoded = base64.b64decode(key + "=" * (-len(key) % 4), validate=True).decode()
        if ":" in decoded and decoded.split(":", 1)[0].startswith("N"):
            if not c.get("namespace"):
                c["namespace"] = decoded.split(":", 1)[0]
            return key
    except Exception:
        pass
    return base64.b64encode(f'{c["namespace"]}:{key}'.encode()).decode()


def hackuity_call(method, path, body=None):
    c = STATE["hackuity"]
    if not c.get("baseUrl"):
        return {"status": 0, "data": "Hackuity is not configured"}
    tok = hackuity_token(c)
    path = path.replace("{ns}", c["namespace"]).replace("{namespace}", c["namespace"])
    return _http(method, c["baseUrl"].rstrip("/") + "/" + path.lstrip("/"),
                 {"Authorization": f"Basic {tok}"}, body, c.get("verifySsl", True))


def jira_call(method, path, body=None):
    c = STATE["jira"]
    if not c.get("baseUrl"):
        return {"status": 0, "data": "Jira is not configured"}
    if c.get("authType") == "bearer":  # Jira Data Center / Server PAT
        auth = f'Bearer {c["token"]}'
    else:  # Jira Cloud: email + API token
        auth = "Basic " + base64.b64encode(f'{c["email"]}:{c["token"]}'.encode()).decode()
    return _http(method, c["baseUrl"].rstrip("/") + "/" + path.lstrip("/"),
                 {"Authorization": auth}, body, c.get("verifySsl", True))


# ------------------------------------------------------------- business logic
def pick(d, *keys, default=""):
    """Return first non-empty value among (possibly dotted) keys."""
    for k in keys:
        v = d
        for part in k.split("."):
            v = v.get(part) if isinstance(v, dict) else None
        if v not in (None, "", [], {}):
            return v
    return default


def finding_to_issue(f, project_key, issue_type):
    title = pick(f, "name", "title", "vulnerability.name", "vulnName", "id", default="Hackuity finding")
    asset = pick(f, "asset.name", "assetName", "asset.id", "assetId")
    score = pick(f, "trueRiskScore", "score.trs", "scoreBase", "score")
    summary = f"[Hackuity] {title}" + (f" on {asset}" if asset else "")
    desc = (f"Imported from Hackuity.\n\n*Finding ID:* {pick(f, 'id')}\n*Asset:* {asset}\n"
            f"*Score:* {score}\n\n{{code:json}}\n{json.dumps(f, indent=2)[:25000]}\n{{code}}")
    return {"fields": {"project": {"key": project_key}, "summary": summary[:250],
                       "issuetype": {"name": issue_type}, "description": desc,
                       "labels": ["hackuity"]}}


def push_findings(payload):
    results = []
    for f in payload.get("findings", []):
        issue = finding_to_issue(f, payload["projectKey"], payload.get("issueType", "Task"))
        # REST v2 accepts a plain-text description on both Cloud and Data Center
        r = jira_call("POST", "/rest/api/2/issue", issue)
        results.append({"findingId": pick(f, "id"), "status": r["status"],
                        "issueKey": (r["data"] or {}).get("key") if isinstance(r["data"], dict) else None,
                        "response": r["data"]})
    return {"status": 200, "data": results}



# ------------------------------------------- deactivated findings -> close tickets
def _items(d):
    if isinstance(d, list):
        return d
    if isinstance(d, dict):
        for k in ("searchFindings", "items", "results", "findings", "data", "content"):
            if isinstance(d.get(k), list):
                return d[k]
    return []


def _next_token(d):
    if isinstance(d, dict):
        for k in ("nextPageToken", "pageToken", "next"):
            if isinstance(d.get(k), str) and d[k]:
                return d[k]
    return None


def _tickets_of(f):
    """Collect linked tickets from every *PmIssues field (finding, asset, perimeter).
    Each field is {toolOrConfig: [SearchPmIssue, ...]} or a plain list."""
    out = []
    for key, val in f.items():
        if not key.lower().endswith("pmissues") or not val:
            continue
        level = key[: -len("PmIssues")] or "finding"
        groups = val.values() if isinstance(val, dict) else [val]
        for grp in groups:
            for t in (grp if isinstance(grp, list) else [grp]):
                if isinstance(t, dict) and (t.get("issueFriendlyKey") or t.get("issueKey")):
                    out.append({"key": t.get("issueFriendlyKey") or t.get("issueKey"),
                                "url": t.get("issueGuiUrl", ""), "linkedVia": level,
                                "mappingId": t.get("issueMappingId") or t.get("mappingId") or t.get("id")})
    return out


def scan_deactivated(p):
    """1) search deactivated findings (+ status / ignored filters), walking every page
       2) optional text filter  3) collect their tickets  4) read each ticket's Jira status."""
    page_size = 1000  # API maximum
    crit = {"searchCriteriaType": "BASIC", "limit": page_size,
            "findingStatusDeactivated": True}
    if p.get("states"):
        crit["findingStatusStates"] = p["states"]
    if p.get("ignored") in (True, False):
        crit["findingStatusIgnored"] = p["ignored"]
    crit.update(p.get("extraCriteria") or {})
    max_findings = int(p.get("maxFindings") or 0)  # 0 = no cap
    flt = (p.get("textFilter") or "").strip().lower()

    total, scanned, token, rows, tickets, debug = None, 0, None, [], {}, None
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    out_dir = os.path.join(p.get("exportRoot") or EXPORT_ROOT, f"scan_{stamp}")
    os.makedirs(out_dir, exist_ok=True)
    f_path = os.path.join(out_dir, "deactivated_findings.csv")
    f_csv = open(f_path, "w", newline="", encoding="utf-8")
    fw = csv.writer(f_csv)
    fw.writerow(["finding_id", "name", "asset", "sub_state", "tickets"])
    while True:
        # Use either offset or pageToken, never both (API rule)
        body = dict(crit, **({"pageToken": token} if token else {"offset": 0}))
        r = hackuity_call("POST", "/api/v1/namespaces/{ns}/search/findings", body)
        if not 200 <= r["status"] < 300:
            f_csv.close()
            return {"status": r["status"], "data": {"error": "Hackuity search failed",
                                                    "criteriaSent": body, "detail": r["data"]}}
        d = r["data"] if isinstance(r["data"], dict) else {}
        if total is None:
            total = d.get("total")
        batch = d.get("searchFindings") or _items(d)
        if not batch and scanned == 0:
            debug = {"responseKeys": list(d.keys()), "criteriaSent": body}
        for f in batch:
            if flt and flt not in json.dumps(f).lower():
                continue
            tks = _tickets_of(f)
            fw.writerow([f.get("id"), pick(f, "name", "title", "vulnerability.name"),
                         pick(f, "assetEffectiveName", "assetAbsoluteName", "assetId"),
                         pick(f, "status.subState", "subState"), " ".join(t["key"] for t in tks)])
            if len(rows) < 5000:  # keep the on-screen list manageable
                rows.append({"id": f.get("id"),
                             "name": pick(f, "name", "title", "vulnerability.name"),
                             "asset": pick(f, "assetEffectiveName", "assetAbsoluteName", "assetId"),
                             "subState": pick(f, "status.subState", "subState"),
                             "tickets": [t["key"] for t in tks]})
            for t in tks:
                e = tickets.setdefault(t["key"], {"key": t["key"], "url": t["url"],
                                                  "linkedVia": set(), "mappingIds": set(), "findings": 0})
                e["linkedVia"].add(t["linkedVia"])
                if t.get("mappingId"):
                    e["mappingIds"].add(t["mappingId"])
                e["findings"] += 1
        scanned += len(batch)
        sys.stderr.write(f"  scanned {scanned}/{total} findings, {len(tickets)} tickets so far\n")
        token = d.get("nextPageToken")
        # nextPageToken is present even on the last page: stop on a short page
        if len(batch) < page_size or not token or (max_findings and scanned >= max_findings):
            break

    if STATE["jira"].get("baseUrl"):
        for k, e in tickets.items():
            r = jira_call("GET", f"/rest/api/2/issue/{k}?fields=status,summary")
            if 200 <= r["status"] < 300:
                st = r["data"]["fields"]["status"]
                e.update(summary=r["data"]["fields"].get("summary"), jiraStatus=st["name"],
                         done=st.get("statusCategory", {}).get("key") == "done")
            else:
                e.update(jiraStatus=f"HTTP {r['status']}", done=None)
    f_csv.close()
    for e in tickets.values():
        e["linkedVia"] = sorted(e["linkedVia"])
        e["mappingIds"] = sorted(e["mappingIds"])
    tlist = sorted(tickets.values(), key=lambda x: x["key"])
    t_path = os.path.join(out_dir, "linked_tickets.csv")
    with open(t_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["ticket", "jira_status", "is_done", "summary", "linked_via", "nb_findings",
                    "issue_mapping_ids", "url"])
        for t in tlist:
            w.writerow([t["key"], t.get("jiraStatus", ""), t.get("done", ""), t.get("summary", ""),
                        " ".join(t["linkedVia"]), t["findings"], " ".join(t["mappingIds"]), t.get("url", "")])
    result = {"total": total, "scanned": scanned, "findingsShown": len(rows), "findings": rows,
              "debug": debug, "tickets": tlist, "exportDir": out_dir,
              "criteria": {k: v for k, v in crit.items() if k != "limit"}}
    j_path = os.path.join(out_dir, "scan_result.json")
    with open(j_path, "w", encoding="utf-8") as fh:
        json.dump({k: v for k, v in result.items() if k != "findings"}, fh, indent=2, default=str)
    LAST_EXPORT.update(findings=f_path, tickets=t_path, json=j_path, dir=out_dir)
    return {"status": 200, "data": result}


def remove_links(mapping_ids, dry_run):
    """Remove the ticket links (issue mappings) in Hackuity.
    Uses DELETE /api/v1/namespaces/{ns}/projectManagerIssueMappings/{issueMappingId}
    (exists in the Hackuity API but is not in the public API reference)."""
    if not mapping_ids:
        return "no issueMappingId found", False
    if dry_run:
        return f"would remove {len(mapping_ids)} link(s) in Hackuity", True
    res, all_ok = [], True
    for mid in mapping_ids:
        r = hackuity_call("DELETE", "/api/v1/namespaces/{ns}/projectManagerIssueMappings/"
                          + urllib.parse.quote(mid, safe=""))
        ok = 200 <= r["status"] < 300
        all_ok &= ok
        res.append(f"{mid}: {'removed' if r['status'] == 200 else 'accepted (async)' if ok else 'FAILED HTTP ' + str(r['status'])}")
    return "; ".join(res), all_ok


def close_tickets(p):
    """Close each ticket in Jira (dryRun=True only reports), then optionally remove its
    link in Hackuity (removeLinks=True, only for tickets closed / already closed)."""
    wanted = (p.get("transitionName") or "").strip().lower()
    comment = (p.get("comment") or "").strip()
    dry = p.get("dryRun", True)
    rm = bool(p.get("removeLinks"))
    mappings = p.get("mappings") or {}
    out = []
    for key in p.get("keys", []):
        closed, row = False, {"key": key}
        st = jira_call("GET", f"/rest/api/2/issue/{key}?fields=status")
        already = (200 <= st["status"] < 300 and
                   st["data"]["fields"]["status"].get("statusCategory", {}).get("key") == "done")
        if already:
            row["result"], closed = f"already closed in Jira ({st['data']['fields']['status']['name']})", True
        else:
            r = jira_call("GET", f"/rest/api/2/issue/{key}/transitions")
            if not 200 <= r["status"] < 300:
                row.update(result=f"cannot read transitions (HTTP {r['status']})", detail=r["data"])
            else:
                trs = r["data"].get("transitions", [])
                tr = next((t for t in trs if wanted and t["name"].lower() == wanted), None) or \
                     next((t for t in trs if t.get("to", {}).get("statusCategory", {}).get("key") == "done"), None)
                if not tr:
                    row.update(result="no 'done' transition available", available=[t["name"] for t in trs])
                elif dry:
                    row["result"], closed = f"DRY RUN: would apply '{tr['name']}' -> {tr['to']['name']}", True
                else:
                    if comment:
                        jira_call("POST", f"/rest/api/2/issue/{key}/comment", {"body": comment})
                    r = jira_call("POST", f"/rest/api/2/issue/{key}/transitions", {"transition": {"id": tr["id"]}})
                    closed = 200 <= r["status"] < 300
                    row["result"] = f"closed via '{tr['name']}'" if closed else f"FAILED HTTP {r['status']}"
                    if not closed:
                        row["detail"] = r["data"]
        if rm:
            if closed:
                row["linkRemoval"], ok = remove_links(mappings.get(key, []), dry)
                if not ok:
                    row["linkRemovalFailed"] = True
            else:
                row["linkRemoval"] = "skipped (ticket not closed)"
        out.append(row)
    if LAST_EXPORT.get("dir"):
        name = "close_dry_run.csv" if dry else "close_log.csv"
        path = os.path.join(LAST_EXPORT["dir"], name)
        with open(path, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["ticket", "jira_result", "hackuity_link_removal", "detail"])
            for o in out:
                extra = o.get("detail") or o.get("available")
                w.writerow([o["key"], o["result"], o.get("linkRemoval", "not requested"),
                            json.dumps(extra) if extra else ""])
        LAST_EXPORT["closelog"] = path
    return {"status": 200, "data": out}


# ----------------------------------------------------------------- web server
class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *a):
        sys.stderr.write("  " + (fmt % a) + "\n")

    def _send(self, code, body, ctype="application/json"):
        raw = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            return self._send(200, HTML, "text/html")
        if self.path.startswith("/api/export/"):
            kind = self.path.rsplit("/", 1)[-1]
            path = LAST_EXPORT.get(kind)
            if not path or not os.path.exists(path):
                return self._send(404, {"error": "run a scan first"})
            with open(path, "rb") as fh:
                raw = fh.read()
            self.send_response(200)
            self.send_header("Content-Type", "application/json" if path.endswith(".json") else "text/csv")
            self.send_header("Content-Disposition", f'attachment; filename="{os.path.basename(path)}"')
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            return self.wfile.write(raw)
        if self.path == "/api/config":
            safe = {k: {kk: vv for kk, vv in v.items() if kk not in ("apiKey", "token")}
                    for k, v in STATE.items()}
            return self._send(200, safe)
        self._send(404, {"error": "not found"})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        try:
            p = json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            return self._send(400, {"error": "invalid JSON"})
        route = self.path
        if route == "/api/config":
            for side in ("hackuity", "jira"):
                if side in p:
                    STATE[side].update({k: v for k, v in p[side].items() if v not in (None, "")})
            return self._send(200, {"ok": True})
        if route == "/api/test/hackuity":
            return self._send(200, hackuity_call("GET", "/api/v1/echo/user"))
        if route == "/api/test/jira":
            path = "/rest/api/2/myself"
            return self._send(200, jira_call("GET", path))
        if route == "/api/proxy/hackuity":
            return self._send(200, hackuity_call(p.get("method", "GET"), p["path"], p.get("body")))
        if route == "/api/proxy/jira":
            return self._send(200, jira_call(p.get("method", "GET"), p["path"], p.get("body")))
        if route == "/api/findings/search":
            return self._send(200, hackuity_call("POST", "/api/v1/namespaces/{ns}/search/findings", p))
        if route == "/api/deactivated/scan":
            return self._send(200, scan_deactivated(p))
        if route == "/api/deactivated/close":
            return self._send(200, close_tickets(p))
        if route == "/api/push":
            return self._send(200, push_findings(p))
        self._send(404, {"error": "not found"})


HTML = r"""<!doctype html><html><head><meta charset="utf-8"><title>Hackira Integration</title>
<style>
body{font-family:system-ui,sans-serif;margin:0;background:#f4f6fa;color:#1d2433}
header{background:#1d2433;color:#fff;padding:14px 24px;font-size:18px;font-weight:600}
main{max-width:1200px;margin:auto;padding:20px;display:grid;gap:16px}
.card{background:#fff;border-radius:10px;padding:16px 20px;box-shadow:0 1px 3px #0002}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px}
h2{margin:0 0 12px;font-size:16px} label{display:block;font-size:12px;color:#556;margin-top:8px}
input,select,textarea{width:100%;box-sizing:border-box;padding:7px;border:1px solid #cdd3df;border-radius:6px;font:inherit}
textarea{font-family:monospace;font-size:12px;min-height:90px}
button{margin-top:10px;padding:8px 14px;border:0;border-radius:6px;background:#3b5bdb;color:#fff;cursor:pointer}
button.sec{background:#e7ebf3;color:#1d2433} .row{display:flex;gap:8px;align-items:end}
pre{background:#0f1420;color:#cfe3ff;padding:10px;border-radius:6px;max-height:320px;overflow:auto;font-size:12px}
.warn{background:#fff4e6;border-left:4px solid #f08c00;padding:8px 12px;border-radius:4px;font-size:13px;margin:0 0 10px}
.ok{color:#2b8a3e;font-weight:600}.ko{color:#c92a2a;font-weight:600}
table{width:100%;border-collapse:collapse;font-size:13px}td,th{border-bottom:1px solid #e4e8f0;padding:5px;text-align:left}
</style></head><body>
<header>Hackira Integration: Automatic Closing of Tickets for Deactivated Assets <span style="font-weight:400;font-size:12px;opacity:.7">credentials stay in local memory only</span></header>
<main>
<div class="grid2">
 <div class="card"><h2>Hackuity</h2>
  <label>Corporate base endpoint</label><input id="hyUrl" placeholder="https://xxxxxxxxxx.corp.api.hackuity.io">
  <label>Namespace</label><input id="hyNs" placeholder="N123456789012">
  <label>API key (paste exactly as shown in Hackuity)</label><input id="hyKey" type="password">
  <label><input type="checkbox" id="hySsl" checked style="width:auto"> Verify TLS certificate</label>
  <button onclick="save('hackuity')">Save</button> <button class="sec" onclick="test('hackuity')">Test connection</button>
  <div id="hyStatus"></div></div>
 <div class="card"><h2>Jira</h2>
  <label>Base URL</label><input id="jUrl" placeholder="https://yourcompany.atlassian.net">
  <label>Auth type</label><select id="jAuth" onchange="jAuthChg()">
   <option value="basic">Jira Cloud (email + API token)</option><option value="bearer">Jira Data Center / Server (PAT)</option></select>
  <div id="jEmailBox"><label>Email</label><input id="jEmail"></div>
  <label>API token / PAT</label><input id="jTok" type="password">
  <label><input type="checkbox" id="jSsl" checked style="width:auto"> Verify TLS certificate</label>
  <button onclick="save('jira')">Save</button> <button class="sec" onclick="test('jira')">Test connection</button>
  <div id="jStatus"></div></div>
</div>

<div class="card"><h2>Deactivated findings → close Jira tickets</h2>
 <p class="warn">⚠ Please note that if the asset(s) is re-activated, associated findings will be activated and added back to active Remediation Groups which new tickets may be opened.</p>
 <div class="row">
  <div style="flex:1"><label>Finding status</label><select id="dState"><option>OPEN</option><option>CLOSED</option><option value="">Any</option></select></div>
  <div style="flex:1"><label>Finding ignored</label><select id="dIgn"><option value="false">False</option><option value="true">True</option><option value="">Any</option></select></div>
  <div style="flex:1"><label>Max findings to scan (0 = all)</label><input id="dMax" type="number" value="0"></div>
  <div style="flex:1"><label>Optional text filter on finding (empty = all deactivated findings)</label><input id="dFilter" value="" placeholder="e.g. a source or asset name"></div>
  <div style="flex:2"><label>Extra Hackuity search criteria (JSON, optional)</label><input id="dExtra" placeholder='{"assetPrimaryTypes":["CONTAINER_IMAGE"]}'></div>
  <div><button onclick="scanD()">1. Scan</button></div></div>
 <div id="dSummary"></div>
 <div id="dExport" style="display:none;margin:6px 0">Export:
  <a href="/api/export/tickets">Linked tickets (CSV)</a> ·
  <a href="/api/export/findings">All scanned findings (CSV)</a> ·
  <a href="/api/export/json">Scan summary (JSON)</a> ·
  <a href="/api/export/closelog">Last close / dry-run log (CSV)</a>
  <span style="color:#889;font-size:12px" id="dExportDir"></span></div>
 <div id="dTickets"></div>
 <details><summary style="cursor:pointer;margin-top:8px">Deactivated findings list</summary><div id="dFindings"></div></details>
 <div class="row">
  <div style="flex:1"><label>Jira transition name (empty = first "Done"-category transition)</label><input id="dTrans" placeholder="Done"></div>
  <div style="flex:2"><label>Comment added before closing (optional)</label><input id="dComment" value="Closed automatically: the related Hackuity asset is deactivated."></div></div>
 <label style="margin-top:10px"><input type="checkbox" id="dRemove" style="width:auto"> <b>Remove ticket link in Hackuity after closing</b></label>
 <p style="font-size:12px;color:#667;margin:2px 0 0 22px">Deletes the link between the ticket and its findings / asset in Hackuity, only for tickets that are closed (or already closed) in Jira. Uses an endpoint that is not in the public API reference.</p>
 <button class="sec" onclick="closeD(true)">2. Dry run</button> <button onclick="closeD(false)" style="background:#c92a2a">3. Close selected tickets</button>
 <pre id="dOut" style="display:none"></pre>
</div>

<div class="card"><h2>Hackuity findings → Jira issues</h2>
 <div class="row">
  <div style="flex:1"><label>Min base score</label><input id="minScore" type="number" step="0.1" value="7"></div>
  <div style="flex:1"><label>Status</label><select id="fStatus"><option>OPEN</option><option>CLOSED</option></select></div>
  <div style="flex:1"><label>Limit</label><input id="fLimit" type="number" value="20"></div>
  <div><button onclick="searchF()">Search findings</button></div></div>
 <div id="fTable"></div>
 <div class="row">
  <div style="flex:1"><label>Jira project key</label><input id="pKey" placeholder="SEC"></div>
  <div style="flex:1"><label>Issue type</label><input id="iType" value="Task"></div>
  <div><button onclick="push()">Create Jira issues for selected</button></div></div>
 <pre id="pushOut" style="display:none"></pre>
</div>

<div class="grid2">
 <div class="card"><h2>Hackuity API console</h2>
  <div class="row"><select id="hyM" style="width:90px"><option>GET</option><option>POST</option><option>PUT</option><option>PATCH</option><option>DELETE</option></select>
  <input id="hyP" value="/api/v1/namespaces/{ns}/tags"></div>
  <label>JSON body (optional) · <code>{ns}</code> is replaced by your namespace</label><textarea id="hyB"></textarea>
  <button onclick="consoleCall('hackuity')">Send</button><pre id="hyOut"></pre></div>
 <div class="card"><h2>Jira API console</h2>
  <div class="row"><select id="jM" style="width:90px"><option>GET</option><option>POST</option><option>PUT</option><option>PATCH</option><option>DELETE</option></select>
  <input id="jP" value="/rest/api/2/project"></div>
  <label>JSON body (optional)</label><textarea id="jB"></textarea>
  <button onclick="consoleCall('jira')">Send</button><pre id="jOut"></pre></div>
</div>
</main>
<script>
const $=id=>document.getElementById(id); let FINDINGS=[];
const post=(u,b)=>fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})}).then(r=>r.json());
function jAuthChg(){$('jEmailBox').style.display=$('jAuth').value==='basic'?'':'none'}
async function save(side){
 const cfg= side==='hackuity'
  ? {hackuity:{baseUrl:$('hyUrl').value.trim(),namespace:$('hyNs').value.trim(),apiKey:$('hyKey').value,verifySsl:$('hySsl').checked}}
  : {jira:{baseUrl:$('jUrl').value.trim(),authType:$('jAuth').value,email:$('jEmail').value.trim(),token:$('jTok').value,verifySsl:$('jSsl').checked}};
 await post('/api/config',cfg); status(side,'Saved',true)}
function status(side,msg,ok){$(side==='hackuity'?'hyStatus':'jStatus').innerHTML=`<p class="${ok?'ok':'ko'}">${msg}</p>`}
async function test(side){await save(side); const r=await post('/api/test/'+side);
 const ok=r.status>=200&&r.status<300;
 const who= side==='jira'? (r.data&&(r.data.displayName||r.data.name)) : (r.data&&r.data.userId);
 status(side, ok?`Connected ✔ ${who?'('+who+')':''}`:`Failed (HTTP ${r.status}): ${typeof r.data==='string'?r.data:JSON.stringify(r.data).slice(0,300)}`, ok)}
async function consoleCall(side){
 const p= side==='hackuity'?'hy':'j'; let body=$(p+'B').value.trim();
 if(body){try{body=JSON.parse(body)}catch(e){$(p+'Out').textContent='Invalid JSON body';return}} else body=null;
 const r=await post('/api/proxy/'+side,{method:$(p+'M').value,path:$(p+'P').value,body});
 $(p+'Out').textContent=`HTTP ${r.status}\n`+JSON.stringify(r.data,null,2)}
const g=(o,...ks)=>{for(const k of ks){const v=k.split('.').reduce((a,p)=>a&&a[p],o); if(v!==undefined&&v!==null&&v!=='')return v}return ''};
async function searchF(){
 const r=await post('/api/findings/search',{searchCriteriaType:'BASIC',offset:0,limit:+$('fLimit').value,
   sortFields:[{fieldName:'updatedAt',desc:true}],findingStatusStates:[$('fStatus').value],findingScoreBaseMin:+$('minScore').value});
 if(r.status<200||r.status>=300){$('fTable').innerHTML=`<p class="ko">HTTP ${r.status}: ${JSON.stringify(r.data).slice(0,400)}</p>`;return}
 const d=r.data; FINDINGS=Array.isArray(d)?d:(d.searchFindings||d.items||d.results||d.findings||d.data||[]);
 if(!FINDINGS.length){$('fTable').innerHTML='<p>No findings returned. Raw response:</p><pre>'+JSON.stringify(d,null,2).slice(0,3000)+'</pre>';return}
 $('fTable').innerHTML='<table><tr><th><input type=checkbox onclick="document.querySelectorAll(\'.fchk\').forEach(c=>c.checked=this.checked)" style="width:auto"></th><th>ID</th><th>Name</th><th>Asset</th><th>Score</th><th>Updated</th></tr>'+
  FINDINGS.map((f,i)=>`<tr><td><input type=checkbox class=fchk data-i=${i} style="width:auto"></td><td>${g(f,'id')}</td><td>${g(f,'name','title','vulnerability.name','vulnName')}</td><td>${g(f,'asset.name','assetName','assetId')}</td><td>${g(f,'trueRiskScore','score.trs','scoreBase','score')}</td><td>${g(f,'updatedAt')}</td></tr>`).join('')+'</table>'}
async function push(){
 const sel=[...document.querySelectorAll('.fchk:checked')].map(c=>FINDINGS[+c.dataset.i]);
 if(!sel.length)return alert('Select at least one finding'); if(!$('pKey').value)return alert('Enter a Jira project key');
 if(!confirm(`Create ${sel.length} Jira issue(s) in ${$('pKey').value}?`))return;
 const r=await post('/api/push',{findings:sel,projectKey:$('pKey').value.trim(),issueType:$('iType').value.trim()});
 $('pushOut').style.display='';$('pushOut').textContent=JSON.stringify(r.data,null,2)}

let DT=[];
async function scanD(){
 let extra={}; if($('dExtra').value.trim()){try{extra=JSON.parse($('dExtra').value)}catch(e){return alert('Extra criteria is not valid JSON')}}
 $('dSummary').innerHTML='<p>Scanning… (large sets take a while; progress is shown in the terminal)</p>';
 const r=await post('/api/deactivated/scan',{states:$('dState').value?[$('dState').value]:null,ignored:$('dIgn').value===''?null:$('dIgn').value==='true',maxFindings:+$('dMax').value,textFilter:$('dFilter').value,extraCriteria:extra});
 if(r.status!==200){$('dSummary').innerHTML=`<p class="ko">HTTP ${r.status}: ${JSON.stringify(r.data).slice(0,500)}</p>`;return}
 const d=r.data; DT=d.tickets; $('dExport').style.display=''; $('dExportDir').textContent='(also saved in '+d.exportDir+')';
 $('dSummary').innerHTML=`<p><b>${d.total??'?'}</b> matching findings in Hackuity · <b>${d.scanned}</b> scanned · <b>${DT.length}</b> linked tickets (${DT.filter(t=>t.done===false).length} still open in Jira)</p>`+(d.debug?`<p class="ko">No findings returned. Debug: <code>${JSON.stringify(d.debug)}</code></p>`:'');
 $('dTickets').innerHTML=DT.length?'<table><tr><th><input type=checkbox onclick="document.querySelectorAll(\'.dchk\').forEach(c=>c.checked=this.checked)" style="width:auto"></th><th>Ticket</th><th>Jira status</th><th>Summary</th><th>Linked via</th><th># findings</th></tr>'+
  DT.map((t,i)=>`<tr><td><input type=checkbox class=dchk data-k="${t.key}" ${t.done===false?'checked':''} style="width:auto"></td><td>${t.url?`<a href="${t.url}" target=_blank>${t.key}</a>`:t.key}</td><td class="${t.done?'ok':''}">${t.jiraStatus||'?'}</td><td>${t.summary||''}</td><td>${t.linkedVia.join(', ')}</td><td>${t.findings}</td></tr>`).join('')+'</table>':'<p>No tickets linked to these findings.</p>';
 $('dFindings').innerHTML='<table><tr><th>ID</th><th>Name</th><th>Asset</th><th>Sub-state</th><th>Tickets</th></tr>'+d.findings.map(f=>`<tr><td>${f.id}</td><td>${typeof f.name==='object'?JSON.stringify(f.name):f.name}</td><td>${f.asset}</td><td>${f.subState}</td><td>${f.tickets.join(', ')}</td></tr>`).join('')+'</table>'}
async function closeD(dry){
 const keys=[...document.querySelectorAll('.dchk:checked')].map(c=>c.dataset.k);
 if(!keys.length)return alert('Select at least one ticket');
 if(!dry&&!confirm(`Close ${keys.length} Jira ticket(s)? This changes their status in Jira.`))return;
 const rm=$('dRemove').checked, mappings={}; DT.forEach(t=>mappings[t.key]=t.mappingIds||[]);
 if(!dry&&rm&&!confirm('Ticket links will also be removed in Hackuity for the closed tickets. Continue?'))return;
 const r=await post('/api/deactivated/close',{keys,dryRun:dry,transitionName:$('dTrans').value,comment:dry?'':$('dComment').value,removeLinks:rm,mappings});
 $('dOut').style.display='';$('dOut').textContent=JSON.stringify(r.data,null,2)}
</script></body></html>"""


def load_headless_config(path):
    """Credentials from a JSON config file and/or environment variables (env wins)."""
    cfg = {"hackuity": {}, "jira": {}, "scan": {}, "close": {}}
    if path:
        with open(path, encoding="utf-8") as fh:
            for k, v in json.load(fh).items():
                cfg.setdefault(k, {}).update(v)
    env = os.environ.get
    for side, key, var in [("hackuity", "baseUrl", "HY_BASE_URL"), ("hackuity", "namespace", "HY_NAMESPACE"),
                           ("hackuity", "apiKey", "HY_API_KEY"), ("jira", "baseUrl", "JIRA_BASE_URL"),
                           ("jira", "email", "JIRA_EMAIL"), ("jira", "token", "JIRA_TOKEN"),
                           ("jira", "authType", "JIRA_AUTH_TYPE")]:
        if env(var):
            cfg[side][key] = env(var)
    return cfg


def run_headless(a):
    cfg = load_headless_config(a.config)
    STATE["hackuity"].update(cfg["hackuity"]); STATE["jira"].update(cfg["jira"])
    for side, keys in (("hackuity", ("baseUrl", "apiKey")), ("jira", ("baseUrl", "token"))):
        missing = [k for k in keys if not STATE[side].get(k)]
        if missing:
            print(f"ERROR: missing {side} settings: {missing}", file=sys.stderr); return 2
    scan = {"states": ["OPEN"], "ignored": False, **cfg.get("scan", {})}
    if a.export_dir:
        scan["exportRoot"] = a.export_dir
    print(f"[{datetime.datetime.now():%Y-%m-%d %H:%M:%S}] scanning deactivated findings {scan}")
    r = scan_deactivated(scan)
    if r["status"] != 200:
        print("ERROR:", json.dumps(r["data"])[:2000], file=sys.stderr); return 1
    d = r["data"]
    to_close = [t["key"] for t in d["tickets"] if t.get("done") is False]
    print(f"total={d['total']} scanned={d['scanned']} tickets={len(d['tickets'])} open_in_jira={len(to_close)}")
    print(f"exports: {d['exportDir']}")
    if a.close and a.remove_links:
        # tickets already closed in Jira but still linked in Hackuity are processed too
        to_close = [t["key"] for t in d["tickets"] if t.get("done") is not None]
    if a.close and to_close:
        c = cfg.get("close", {})
        res = close_tickets({"keys": to_close, "dryRun": not a.apply,
                             "removeLinks": a.remove_links,
                             "mappings": {t["key"]: t["mappingIds"] for t in d["tickets"]},
                             "transitionName": c.get("transitionName", ""),
                             "comment": c.get("comment", "Closed automatically: the related Hackuity asset is deactivated.")})
        failed = [o for o in res["data"] if o["result"].startswith(("FAILED", "cannot", "no "))
                  or o.get("linkRemovalFailed")]
        print(f"{'closed' if a.apply else 'dry-run'}: {len(res['data']) - len(failed)} ok, {len(failed)} failed")
        for o in failed:
            print("  ", o["key"], o["result"], o.get("linkRemoval", ""), file=sys.stderr)
        return 1 if failed else 0
    return 0


def main():
    ap = argparse.ArgumentParser(description="Hackira Integration: Automatic Closing of Tickets for Deactivated Assets")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--no-browser", action="store_true")
    ap.add_argument("--headless", action="store_true", help="run the deactivated-findings scan without UI (for cron)")
    ap.add_argument("--config", help="JSON config file for --headless (env vars override it)")
    ap.add_argument("--close", action="store_true", help="with --headless: process tickets still open in Jira")
    ap.add_argument("--apply", action="store_true", help="with --close: really close them (otherwise dry run)")
    ap.add_argument("--remove-links", action="store_true",
                    help="with --close: remove the ticket link in Hackuity after closing")
    ap.add_argument("--export-dir", help="where to write the exports (default: ./exports next to the script)")
    a = ap.parse_args()
    if a.headless:
        sys.exit(run_headless(a))
    if a.export_dir:
        global EXPORT_ROOT
        EXPORT_ROOT = a.export_dir
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), Handler)
    url = f"http://127.0.0.1:{a.port}"
    print(f"Hackira Integration running on {url}  (Ctrl+C to stop)")
    if not a.no_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
