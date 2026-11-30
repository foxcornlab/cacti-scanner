#!/usr/bin/env python3
"""Detection-only triage for the Cacti 4HTTP2ROOT / 4HTTP2SHELL zero-day.

On 26 November 2026 a researcher using the handle "ek0ms savi0r"
published a working proof of concept for Cacti Core 1.2.31: four HTTP
requests from a fresh, unauthenticated guest session reach command
execution as the account running the Cacti web server and poller.
watchTowr published an FAQ the same day; on 27 November it captured
active exploitation through its Attacker Eye platform and Previdian's
honeypots recorded SQL injection probes against Cacti, and on 29
November watchTowr updated its advisory to say the flaw is exploited
in the wild. Cacti merged a fix into the 1.2.31 maintenance branch
on 28 November (pull request #9013, commit 8910e2a) and published
GitHub advisory GHSA-5x85-g4vc-gq53 on 29 November; the fix is due
in the forthcoming 1.2.32 release, which is not out yet. There is no
CVE identifier for this chain as of 29 November 2026, and it is not
in CISA's Known Exploited Vulnerabilities catalog.

The chain is a stored, second-order SQL injection. A guest can write
a non-numeric value into its own `preview_graphs_per_page` setting
through `auth_profile.php?action=update_data`; Cacti stores it
without checking it is a number. Loading `graph_view.php?action=preview`
drops that stored value into a SQL LIMIT clause, and the database
driver accepts stacked statements, so an extra UPDATE rewrites a row
in the `poller_item` table. A final request to
`graph_realtime.php?action=init` starts the realtime poller, which
passes that row's command field to PHP `popen()` with no allowlist.
Four failures line up: a numeric setting accepts text, stored values
skip request validation, stacked queries are allowed, and the poller
trusts a command string from the database.

The entry condition is the guest account. Cacti disables it by
default (since 0.8.7), so an administrator must have switched it on.
With the guest account off, the unauthenticated chain does not apply
— but Cacti's GHSA covers the same user-setting validation flaw for
a logged-in account with default "Normal User" permissions, which can
reach administrator access and then operating system commands through
intended features. Turning the guest account off is a mitigation, not
a fix: apply the 1.2.31 maintenance patch (PR #9013) or upgrade to
1.2.32 when it ships.

The "ROOT" in 4HTTP2ROOT overstates the privilege. The researcher
demonstrated the chain reaching root in a lab where Cacti's web tier
and poller ran as root; on a normal install the commands run as the
web server user (usually `www-data` or `apache`). That is still a
full compromise of the Cacti application context, and Cacti stores
SNMP community strings, device logins and database credentials, so
the box is a pivot into the management network.

A second, separate flaw matters for older versions. CVE-2026-39893
is a pre-authentication SQL injection in the `rfilter` request
variable, concatenated into a RLIKE clause in `graph_view.php`
without sanitization, in Cacti 1.2.30 and earlier; it is fixed in
1.2.31 and scores CVSS 9.8. Do not confuse the two: several
write-ups tag the 4HTTP2ROOT chain with CVE-2026-39893, but Cacti's
GHSA lists no CVE for the chain, and CVE-2026-39893 is the older
rfilter flaw. This scanner follows Cacti and Ubuntu on that split.

Detection only. This scanner never sends a payload, never submits a
form, and never POSTs anything. It grades a version string against
the fix table, reads the version from a local Cacti install
(`include/cacti_version`), fingerprints a live site from public
reads (the login page's `Version X.Y.Z` footer, one plain GET to
`graph_view.php` to see whether anonymous visitors reach the graph
page, one plain GET to `graph_realtime.php` to see whether the
realtime endpoint answers anonymously), and hunts access logs for
the three endpoint footprints of the chain, correlating them by
client IP. No public scanner was indexed for this flaw when this
tool was written; the public detection coverage so far is
Splunk/KQL/Sigma log rules. That is the gap this scanner fills.
"""

import argparse
import gzip
import json
import re
import sys
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

# ---------------------------------------------------------------------------
# The advisory table
# ---------------------------------------------------------------------------

# No CVE for the 4HTTP2ROOT / 4HTTP2SHELL chain as of 29 Nov 2026.
GHSA = "GHSA-5x85-g4vc-gq53"
GHSA_CVSS = "8.8"  # Cacti's score for the authenticated variant of the flaw
# The older, separate pre-auth SQLi in 1.2.30 and earlier.
OLD_CVE = "CVE-2026-39893"
OLD_CVSS = "9.8"
FIXED = (1, 2, 32)        # forthcoming release, not out as of 29 Nov 2026
CHAIN_CONFIRMED = (1, 2, 31)  # only version the chain was tested against
OLD_CVE_FIXED = (1, 2, 31)    # CVE-2026-39893 fixed in 1.2.31
# Cacti merged the maintenance-branch fix on 28 Nov 2026; the 1.2.31
# branch carries it, but no release does.
PATCH_COMMIT = "8910e2a"
PATCH_PR = "9013"
FIRST_DISCLOSURE = "2026-11-26"
FIRST_EXPLOITATION = "2026-11-27"

VERSION_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?")
# Cacti's login page renders: <div class='versionInfo'>Version 1.2.31 | ...
VERSION_FOOTER_RE = re.compile(r"Version\s+(\d+\.\d+\.\d+)", re.IGNORECASE)
CACTI_VERSION_FILE_RE = re.compile(r"^\s*(\d+\.\d+\.\d+)\s*$")


def parse_version(raw):
    """Parse a Cacti version string.

    Returns (tuple, bare) where tuple is (major, minor, patch) or None
    and bare is True when the string carried no patch number at all
    ("1.2" with no third component). A bare version cannot be graded:
    1.2.30 is vulnerable and 1.2.32 is fixed, and the string does not
    say which it is.
    """
    if raw is None:
        return None, False
    text = str(raw).strip()
    match = VERSION_RE.search(text)
    if not match:
        return None, False
    major, minor = int(match.group(1)), int(match.group(2))
    if match.group(3) is None:
        return None, True
    return (major, minor, int(match.group(3))), False


def fmt_version(version):
    if version is None:
        return "unknown"
    return "%d.%d.%d" % version


def grade_version(version, guest_off=False):
    """Grade one version against the fix table.

    Returns (verdict, detail). Verdicts: PATCHED, VULNERABLE,
    NOT-EXPOSED, UNKNOWN. 1.2.31 is the confirmed 4HTTP2ROOT version
    and has no fixed release yet, so it grades VULNERABLE unless the
    guest account is confirmed off, in which case it drops to
    NOT-EXPOSED for the unauthenticated chain only — the GHSA's
    authenticated variant still applies, so upgrade anyway. 1.2.30
    and earlier grade VULNERABLE on the separate CVE-2026-39893
    pre-auth SQLi, with 4HTTP2ROOT marked unconfirmed there: only
    1.2.31 was tested, and older builds were not confirmed either
    way. A 1.2.31 install with the maintenance-branch patch applied
    still reports version 1.2.31, so the scanner cannot tell a
    patched 1.2.31 from an unpatched one from the outside — it grades
    VULNERABLE and says so.
    """
    if version is None:
        return "UNKNOWN", "no version to grade"
    if version >= FIXED:
        return ("PATCHED",
                "Cacti %s is at or past the fixed release %s, which "
                "carries the 4HTTP2ROOT fix (merged 28 Nov 2026, PR #%s)"
                % (fmt_version(version), fmt_version(FIXED), PATCH_PR))
    if version == CHAIN_CONFIRMED:
        if guest_off:
            return ("NOT-EXPOSED",
                    "Cacti 1.2.31 is the confirmed 4HTTP2ROOT version, but "
                    "the guest account is confirmed off, so the "
                    "unauthenticated four-request chain does not apply — "
                    "this is a mitigation, not a fix: Cacti's %s covers "
                    "the same flaw for a logged-in Normal User, and the "
                    "1.2.31 maintenance patch (PR #%s, commit %s) is still "
                    "unapplied or 1.2.32 is still unreleased, so patch or "
                    "upgrade anyway"
                    % (GHSA, PATCH_PR, PATCH_COMMIT))
        return ("VULNERABLE",
                "Cacti 1.2.31 is the confirmed 4HTTP2ROOT version: with "
                "the guest account enabled, four unauthenticated requests "
                "reach command execution as the web/poller user "
                "(watchTowr captured active exploitation on %s). No fixed "
                "release exists yet — apply the 1.2.31 maintenance patch "
                "(PR #%s, commit %s) or upgrade to 1.2.32 when it ships; "
                "until then disable the guest account and restrict the "
                "web interface to trusted networks. Note: a patched 1.2.31 "
                "branch still reports version 1.2.31, so this grade "
                "cannot tell a patched 1.2.31 from an unpatched one — "
                "check the patch, do not trust the version string"
                % (FIRST_EXPLOITATION, PATCH_PR, PATCH_COMMIT))
    if version < OLD_CVE_FIXED:
        return ("VULNERABLE",
                "Cacti %s is vulnerable to %s (CVSS %s): a "
                "pre-authentication SQL injection in the `rfilter` "
                "request variable in `graph_view.php`, fixed in 1.2.31 — "
                "upgrade to 1.2.31 with the maintenance patch, or to "
                "1.2.32 when it ships. 4HTTP2ROOT itself is unconfirmed "
                "on this version (only 1.2.31 was tested), so do not "
                "read this grade as a clean bill on the zero-day either"
                % (fmt_version(version), OLD_CVE, OLD_CVSS))
    return "UNKNOWN", "Cacti %s falls outside the known table" % fmt_version(version)


# ---------------------------------------------------------------------------
# Live probing: plain GETs only, no POSTs, no payloads, no parameters
# ---------------------------------------------------------------------------

def _http_get(url):
    """One plain GET with a short timeout. Returns (status, headers, body).

    Redirects are followed by urllib, so a 200 here means the final
    page answered. The caller checks the final URL and body to tell a
    graph page from a login redirect.
    """
    req = urllib.request.Request(url, method="GET")
    req.add_header("User-Agent", "cacti-scanner/1.0 (detection-only)")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.headers, resp.read(262144), resp.url
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(262144)
        except Exception:
            body = b""
        return exc.code, exc.headers, body, exc.url if hasattr(exc, "url") else url
    except Exception as exc:  # DNS failure, refused, timeout
        return None, {}, ("error: %s" % exc).encode(), url


def _version_from_login_page(body):
    """Pull the Version X.Y.Z out of Cacti's login page footer."""
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body)
    match = VERSION_FOOTER_RE.search(text)
    if not match:
        return None
    version, _bare = parse_version(match.group(1))
    return version


def _looks_like_cacti(text):
    """Cacti markers in a page body."""
    markers = []
    if "Cacti" in text:
        markers.append("Cacti branding")
    if "versionInfo" in text:
        markers.append("versionInfo footer")
    if "auth_login.php" in text or "login_username" in text:
        markers.append("Cacti login form")
    return markers


def probe_url(base, guest_off=False):
    """Probe a live Cacti site with read-only GETs.

    Fetches the login page for the version, then GETs graph_view.php
    and graph_realtime.php with no credentials and no parameters to
    see whether anonymous visitors reach the graph pages. Returns
    (verdict, detail, version, notes). The guest check is the whole
    point: graph_view.php and graph_realtime.php both set
    $guest_account = true before auth, so with the guest account on
    they answer 200 with the graph page, and with it off they bounce
    the visitor to the login page. No POST, no parameters, no state
    is written — the profile write that starts the attack chain is
    never attempted.
    """
    base = base.rstrip("/")
    notes = []
    version = None

    status, _headers, body, final_url = _http_get(base + "/auth_login.php")
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body)
    if status is None:
        return ("UNKNOWN", "login page at %s did not answer (%s)"
                % (base + "/auth_login.php", text.strip()[:120]), None, notes)
    if status != 200:
        return ("UNKNOWN", "login page at %s answered HTTP %s"
                % (base + "/auth_login.php", status), None, notes)
    markers = _looks_like_cacti(text)
    if not markers:
        return ("NOT-EXPOSED",
                "no Cacti fingerprint in the login page at %s"
                % (base + "/auth_login.php"), None,
                ["the page carries no Cacti branding, no versionInfo "
                 "footer and no Cacti login form"])
    notes.append("Cacti present: %s" % "; ".join(markers))
    version = _version_from_login_page(body)
    if version is not None:
        notes.append("version %s read from the login page footer at %s"
                     % (fmt_version(version), base + "/auth_login.php"))
    else:
        notes.append("login page at %s answers but carries no Version "
                     "footer — the install may hide its version"
                     % (base + "/auth_login.php"))

    # Guest check 1: graph_view.php. With the guest account on, an
    # anonymous GET returns the graph page (200). With it off, Cacti
    # redirects to the login page.
    guest_on = None
    status, _headers, body, final_url = _http_get(base + "/graph_view.php")
    gv_text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body)
    if status == 200 and "auth_login.php" not in final_url:
        if ("cactiTreeNavigationArea" in gv_text
                or "graph_view.php" in gv_text
                or "Preview" in gv_text):
            guest_on = True
            notes.append("graph_view.php answers 200 to an anonymous GET "
                         "with graph-page content — the guest account is "
                         "enabled")
        elif "login_username" in gv_text or "auth_login" in gv_text:
            guest_on = False
            notes.append("graph_view.php answers 200 but serves the login "
                         "form — the guest account is off")
        else:
            notes.append("graph_view.php answers 200 to an anonymous GET "
                         "but the body is neither a graph page nor a login "
                         "form — guest state unclear")
    elif "auth_login.php" in final_url or status in (301, 302, 303, 307, 308):
        guest_on = False
        notes.append("graph_view.php bounces an anonymous GET to the login "
                     "page (HTTP %s, final URL %s) — the guest account is "
                     "off" % (status, final_url))
    elif status is None:
        notes.append("graph_view.php did not answer (%s)"
                     % gv_text.strip()[:120])
    else:
        notes.append("graph_view.php answered HTTP %s to an anonymous GET — "
                     "guest state unclear" % status)

    # Guest check 2: graph_realtime.php, plain GET with no parameters.
    # No action is passed, so the poller is never invoked; this only
    # asks whether the endpoint answers anonymously.
    status, _headers, body, final_url = _http_get(base + "/graph_realtime.php")
    rt_text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body)
    if status == 200 and "auth_login.php" not in final_url:
        if ("graph_realtime" in rt_text or "Realtime" in rt_text
                or "realtime" in rt_text.lower()):
            notes.append("graph_realtime.php answers 200 to an anonymous "
                         "GET — the realtime endpoint is guest-reachable")
            if guest_on is None:
                guest_on = True
        else:
            notes.append("graph_realtime.php answers 200 to an anonymous "
                         "GET but the body carries no realtime markers")
    elif "auth_login.php" in final_url or status in (301, 302, 303, 307, 308):
        notes.append("graph_realtime.php bounces an anonymous GET to the "
                     "login page — the realtime endpoint is not "
                     "guest-reachable")
        if guest_on is None:
            guest_on = False
    elif status is None:
        notes.append("graph_realtime.php did not answer (%s)"
                     % rt_text.strip()[:120])
    else:
        notes.append("graph_realtime.php answered HTTP %s to an anonymous "
                     "GET" % status)

    if version is None:
        return ("UNKNOWN",
                "Cacti is present but the version is not disclosed in "
                "public reads — check Console > About, or grade the "
                "version locally with --version or --local-dir",
                None, notes)

    if guest_on is False:
        verdict, detail = grade_version(version, guest_off=True)
        return verdict, detail, version, notes
    if guest_on is True:
        verdict, detail = grade_version(version, guest_off=False)
        return verdict, detail, version, notes
    # Guest state unclear: grade on the version alone, worst case.
    verdict, detail = grade_version(version, guest_off=False)
    notes.append("guest state could not be confirmed from public reads — "
                 "grading on the version alone, worst case")
    return verdict, detail, version, notes


# ---------------------------------------------------------------------------
# Local inspection: include/cacti_version
# ---------------------------------------------------------------------------

def find_local_version(root):
    """Read the Cacti version from a local install.

    Cacti keeps its version in include/cacti_version, a plain text
    file holding e.g. "1.2.31". Falls back to a Version header in
    include/global.php if the file is absent. Returns
    (version_or_None, notes).
    """
    root = Path(root)
    notes = []
    if not root.exists():
        return None, ["local path %s does not exist" % root]
    version_file = root / "include" / "cacti_version"
    if version_file.is_file():
        try:
            text = version_file.read_text(errors="replace")
        except OSError as exc:
            notes.append("cannot read %s (%s)" % (version_file, exc))
        else:
            match = CACTI_VERSION_FILE_RE.search(text)
            if match:
                version, _bare = parse_version(match.group(1))
                if version is not None:
                    return version, ["version %s read from %s"
                                     % (fmt_version(version), version_file)]
            notes.append("%s does not carry a parseable version"
                         % version_file)
    else:
        notes.append("no include/cacti_version under %s" % root)
    # Fallback: include/global.php sometimes carries the version in a
    # comment or the CACTI_VERSION define.
    global_php = root / "include" / "global.php"
    if global_php.is_file():
        try:
            text = global_php.read_text(errors="replace")
        except OSError:
            pass
        else:
            match = re.search(r"CACTI_VERSION['\"]?\s*[,=]\s*['\"]?(\d+\.\d+\.\d+)",
                              text)
            if match:
                version, _bare = parse_version(match.group(1))
                if version is not None:
                    return version, ["version %s read from %s"
                                     % (fmt_version(version), global_php)]
    notes.append("no Cacti version found under %s — pass the install "
                 "root (the directory holding include/) or use --version"
                 % root)
    return None, notes


def local_checks(root):
    """Local notes for a Cacti install: what to check in the database.

    The chain's footprints live in the database, not the filesystem:
    the guest account flag, the stored preview_graphs_per_page value
    and the poller_item rows. This scanner cannot read the database,
    so it prints the exact checks instead of guessing.
    """
    return [
        "database check 1: SELECT value FROM settings WHERE name = "
        "'guest_user' — 0 (or no row) means no guest account is "
        "configured; a non-zero id means guest access is on",
        "database check 2: SELECT user_id, name, value FROM "
        "settings_user WHERE name = 'preview_graphs_per_page' AND value "
        "NOT REGEXP '^[0-9]+$' — any non-numeric value is the stored "
        "payload of this chain",
        "database check 3: SELECT id, arg1 FROM poller_item WHERE arg1 "
        "NOT LIKE '%rrdtool%' AND arg1 NOT LIKE '%php%' — review any "
        "poller command that is not the usual rrdtool/php invocation",
        "log check: grep cacti.log for 'non-numeric value' warnings from "
        "graph_view.php — the chain's second-order SQL throws them",
        "then apply the 1.2.31 maintenance patch (PR #%s, commit %s) or "
        "upgrade to 1.2.32 when it ships" % (PATCH_PR, PATCH_COMMIT),
    ]


def read_local_dir(path):
    """Inspect a local Cacti install. Returns (version, notes)."""
    version, notes = find_local_version(path)
    notes.extend(local_checks(path))
    return version, notes


# ---------------------------------------------------------------------------
# Access-log hunting: the three footprints of the chain
# ---------------------------------------------------------------------------

# The chain, as Threadlinqs' Sigma rule and the public PoC describe it:
#   1. POST auth_profile.php?action=update_data   (store the bad setting)
#   2. GET  graph_view.php?action=preview        (fire the stored SQL)
#   3. GET  graph_realtime.php?action=init       (run the poller command)
# One client doing all three within ten minutes is the chain; any one
# alone is a weak signal. Access logs carry no POST bodies, so a stage-1
# hit proves the endpoint was called, not what the setting contained.
STAGE_PATTERNS = [
    (re.compile(r"auth_profile\.php[^\"\s]*action=update_data", re.IGNORECASE),
     1, "stage 1: guest profile write (auth_profile.php?action=update_data)"),
    (re.compile(r"graph_view\.php[^\"\s]*action=preview", re.IGNORECASE),
     2, "stage 2: preview read (graph_view.php?action=preview)"),
    (re.compile(r"graph_realtime\.php[^\"\s]*action=init", re.IGNORECASE),
     3, "stage 3: realtime init (graph_realtime.php?action=init)"),
]
IP_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})\b")
# Common log format: [27/Nov/2026:10:00:00 +0000]
TIME_RE = re.compile(r"\[(\d{2})/(\w{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})")
MONTHS = {name: num for num, name in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}


def _parse_log_time(line):
    match = TIME_RE.search(line)
    if not match:
        return None
    day, mon, year, hh, mm, ss = match.groups()
    month = MONTHS.get(mon)
    if month is None:
        return None
    try:
        return datetime(int(year), month, int(day), int(hh), int(mm),
                        int(ss), tzinfo=timezone.utc)
    except ValueError:
        return None


def _open_log(path):
    if str(path).endswith(".gz"):
        return gzip.open(path, "rt", errors="replace")
    return open(path, "r", errors="replace")


def scan_access_log(path):
    """Grep an access log for the chain's footprints.

    Returns (hits, chains, notes). A hit is the matching line with
    the stage that matched. Chains are client IPs that hit all three
    stages within ten minutes — that is the public PoC's footprint,
    and the strongest signal this log can give. A single stage hit
    without the others is listed, not graded as a break-in.
    """
    target = Path(path)
    if not target.exists():
        return [], [], ["access log %s does not exist" % path]
    hits = []
    per_ip = {}  # ip -> {stage: [datetimes]}
    lines = 0
    try:
        handle = _open_log(target)
    except OSError as exc:
        return [], [], ["cannot open access log %s (%s)" % (path, exc)]
    with handle:
        for line in handle:
            lines += 1
            stripped = line.strip()
            if not stripped:
                continue
            for pattern, stage, label in STAGE_PATTERNS:
                if pattern.search(stripped):
                    ip_match = IP_RE.search(stripped)
                    ip = ip_match.group(1) if ip_match else "?"
                    when = _parse_log_time(stripped)
                    hits.append({"line": stripped[:500], "pattern": label,
                                 "ip": ip,
                                 "time": when.isoformat() if when else None})
                    per_ip.setdefault(ip, {}).setdefault(stage, []).append(when)
                    break
            if len(hits) >= 200:
                break
    chains = []
    for ip, stages in per_ip.items():
        if not all(s in stages for s in (1, 2, 3)):
            continue
        firsts = [min(t for t in stages[s] if t is not None)
                  for s in (1, 2, 3) if any(t is not None for t in stages[s])]
        if len(firsts) == 3 and max(firsts) - min(firsts) <= timedelta(minutes=10):
            chains.append({"ip": ip,
                           "reason": "all three chain stages within ten "
                                     "minutes — the public PoC footprint"})
        elif any(t is None for s in (1, 2, 3) for t in stages[s]):
            chains.append({"ip": ip,
                           "reason": "all three chain stages from one "
                                     "client, timestamps unparseable so the "
                                     "ten-minute window could not be checked"})
    notes = ["scanned %d lines of %s, %d matching line%s, %d client%s "
             "showing all three stages"
             % (lines, path, len(hits), "s" if len(hits) != 1 else "",
                len(chains), "s" if len(chains) != 1 else "")]
    if len(hits) >= 200:
        notes.append("hit cap reached (200), refine the search")
    notes.append("a single stage hit is a weak signal on its own — the "
                 "chain is all three stages from one client in ten minutes")
    return hits, chains, notes


# ---------------------------------------------------------------------------
# Inventory mode
# ---------------------------------------------------------------------------

def grade_one(entry, guest_off=False):
    """Grade one inventory entry.

    Entry keys: "version" (string), "url" (Cacti site root URL),
    "local_dir" (Cacti install path). Optional: "access_log" path,
    "guest_off" bool. Returns a result dict.
    """
    result = {"host": entry.get("host") or entry.get("url") or
              entry.get("local_dir") or entry.get("version") or "?"}
    entry_guest_off = bool(entry.get("guest_off", guest_off))
    version = None
    notes = []
    findings = []
    if "version" in entry:
        version, bare = parse_version(entry["version"])
        if version is None:
            notes.append("version %r is not parseable%s"
                         % (entry["version"],
                            " (bare version, patch level unknown)" if bare else ""))
            result["verdict"] = "UNKNOWN"
            result["detail"] = "version %r is not parseable" % entry["version"]
        else:
            verdict, detail = grade_version(version, entry_guest_off)
            result["verdict"] = verdict
            result["detail"] = detail
    elif "url" in entry:
        verdict, detail, found, url_notes = probe_url(entry["url"],
                                                      entry_guest_off)
        result["verdict"] = verdict
        result["detail"] = detail
        notes.extend(url_notes)
        version = found
    elif "local_dir" in entry:
        version, local_notes = read_local_dir(entry["local_dir"])
        notes.extend(local_notes)
        if version is None:
            result["verdict"] = "UNKNOWN"
            result["detail"] = ("no Cacti version found under %s"
                                % entry["local_dir"])
        else:
            verdict, detail = grade_version(version, entry_guest_off)
            result["verdict"] = verdict
            result["detail"] = detail
    else:
        return dict(result, verdict="UNKNOWN",
                    detail="entry has no version, url or local_dir",
                    notes=notes)
    if version is not None:
        result["version"] = fmt_version(version)
    result["notes"] = notes
    log_path = entry.get("access_log")
    if log_path:
        hits, chains, log_notes = scan_access_log(log_path)
        notes.extend(log_notes)
        for hit in hits:
            findings.append({"kind": "ACCESS-LOG-HIT", "line": hit["line"],
                             "reason": hit["pattern"]})
        for chain in chains:
            findings.append({"kind": "CHAIN-FOOTPRINT", "file": chain["ip"],
                             "reason": chain["reason"]})
        if chains and result.get("verdict") in ("PATCHED", "NOT-EXPOSED"):
            old = result["verdict"]
            result["verdict"] = "VULNERABLE"
            notes.append("access log shows the full three-stage chain even "
                         "though the version grades %s — the patch or the "
                         "guest setting does not undo a break-in that "
                         "already happened" % old)
    if findings:
        result["findings"] = findings
    return result


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(
        description="Detection-only triage for the Cacti 4HTTP2ROOT / "
                    "4HTTP2SHELL zero-day (guest-access RCE, exploited in "
                    "the wild since 27 Nov 2026, %s). Never sends payloads "
                    "or POSTs." % GHSA)
    group = parser.add_mutually_exclusive_group(required=False)
    group.add_argument("--version", metavar="VERSION",
                       help="grade a version string, e.g. 1.2.31")
    group.add_argument("--version-file", metavar="FILE",
                       help="read the version from a file (a version string, "
                            "or an include/cacti_version file)")
    group.add_argument("--url", metavar="URL",
                       help="Cacti site root URL, e.g. https://cacti.example.com "
                            "(plain GETs only; the version comes from the "
                            "login page footer, guest state from whether "
                            "graph_view.php answers anonymously)")
    group.add_argument("--local-dir", metavar="DIR",
                       help="local Cacti install root (the directory holding "
                            "include/)")
    group.add_argument("--inventory-json", metavar="FILE",
                       help="grade a fleet from a JSON list of entries")
    group.add_argument("--list", action="store_true",
                       help="print the advisory summary and exit")
    parser.add_argument("--guest-off", action="store_true",
                        help="the guest account is confirmed off — a 1.2.31 "
                             "install grades NOT-EXPOSED for the "
                             "unauthenticated chain instead of VULNERABLE "
                             "(a mitigation, not a fix: the GHSA's "
                             "authenticated variant still applies)")
    parser.add_argument("--access-log", metavar="PATH",
                        help="hunt an access log for the chain's footprints")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable JSON output")
    return parser


def _print_human(result):
    print("host: %s" % result.get("host", "?"))
    if "version" in result:
        print("version: %s" % result["version"])
    print("verdict: %s" % result["verdict"])
    if "detail" in result:
        print("detail: %s" % result["detail"])
    for note in result.get("notes", []):
        print("note: %s" % note)
    for finding in result.get("findings", []):
        print("finding [%s]: %s — %s"
              % (finding.get("kind", "?"), finding.get("file", finding.get("line", "?")),
                 finding.get("reason", "")))


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list:
        print("Cacti 4HTTP2ROOT / 4HTTP2SHELL — unauthenticated RCE via the "
              "guest account, %s" % GHSA)
        print("Affected: Cacti Core 1.2.31 with the guest account enabled "
              "(only version confirmed); 1.2.30 and earlier carry the "
              "separate %s pre-auth SQLi (CVSS %s)" % (OLD_CVE, OLD_CVSS))
        print("Fixed: 1.2.32 (forthcoming, not released as of 29 Nov 2026); "
              "1.2.31 maintenance patch: PR #%s, commit %s (merged 28 Nov "
              "2026)" % (PATCH_PR, PATCH_COMMIT))
        print("Exploitation: PoC published %s; watchTowr captured active "
              "exploitation on %s and reported in-the-wild exploitation on "
              "29 Nov 2026" % (FIRST_DISCLOSURE, FIRST_EXPLOITATION))
        print("Chain: POST auth_profile.php?action=update_data, then "
              "graph_view.php?action=preview, then "
              "graph_realtime.php?action=init — all from a guest session")
        print("CVE: none assigned for this chain as of 29 Nov 2026; %s is "
              "the older rfilter SQLi, not this chain" % OLD_CVE)
        print("CISA KEV: not listed as of 29 Nov 2026")
        print("Mitigation until patched: disable the guest account "
              "(Console > Configuration > Settings > Authentication > "
              "Guest User > None) and restrict the web interface to "
              "trusted networks")
        return 0

    results = []
    if args.inventory_json:
        try:
            entries = json.loads(Path(args.inventory_json).read_text())
        except (OSError, json.JSONDecodeError) as exc:
            print("cannot read inventory %s (%s)" % (args.inventory_json, exc),
                  file=sys.stderr)
            return 3
        if not isinstance(entries, list):
            print("inventory %s is not a JSON list" % args.inventory_json,
                  file=sys.stderr)
            return 3
        for entry in entries:
            results.append(grade_one(entry, args.guest_off))
    else:
        entry = {}
        if args.version:
            entry["version"] = args.version
        elif args.version_file:
            try:
                text = Path(args.version_file).read_text()
            except OSError as exc:
                print("cannot read version file %s (%s)" % (args.version_file, exc),
                      file=sys.stderr)
                return 3
            match = CACTI_VERSION_FILE_RE.search(text)
            if match:
                entry["version"] = match.group(1)
            else:
                version, _bare = parse_version(text.strip())
                entry["version"] = fmt_version(version) if version else text.strip()
        elif args.url:
            entry["url"] = args.url
        elif args.local_dir:
            entry["local_dir"] = args.local_dir
        else:
            parser.print_usage(sys.stderr)
            print("give one of --version, --version-file, --url, --local-dir, "
                  "--inventory-json or --list", file=sys.stderr)
            return 3
        if args.access_log:
            entry["access_log"] = args.access_log
        results.append(grade_one(entry, args.guest_off))

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for result in results:
            _print_human(result)
            print()

    verdicts = [r["verdict"] for r in results]
    if "VULNERABLE" in verdicts:
        return 1
    if "UNKNOWN" in verdicts:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
