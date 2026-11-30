# `cacti-scanner`

Detection-only triage for the `Cacti` `4HTTP2ROOT` / `4HTTP2SHELL` zero-day — unauthenticated remote code execution through the guest account, exploited in the wild since `27 Nov 2026`. On `26 Nov 2026` researcher `ek0ms savi0r` published a working proof of concept: four `HTTP` requests from a fresh, unauthenticated guest session reach command execution as the account running the `Cacti` web server and poller. `watchTowr` published an `FAQ` the same day, captured active exploitation through its `Attacker Eye` platform on `27 Nov`, and updated its advisory on `29 Nov` to say the flaw is exploited in the wild. `Cacti` merged a fix into the `1.2.31` maintenance branch on `28 Nov` (pull request `#9013`, commit `8910e2a`) and published `GHSA-5x85-g4vc-gq53` on `29 Nov`; the fix is due in the forthcoming `1.2.32` release, which is not out yet. There is no `CVE` identifier for this chain as of `29 Nov 2026`, and it is not in `CISA`'s Known Exploited Vulnerabilities catalog. Grades your version against the fix table, reads the version from a local install, fingerprints a live site from public reads, and hunts your access logs for the three footprints of the chain. Nothing here sends a payload, submits a form, or `POST`s anything.

## `What it checks`

The chain is a stored, second-order `SQL` injection. A guest writes a non-numeric value into its own `preview_graphs_per_page` setting through `auth_profile.php?action=update_data`; `Cacti` stores it without checking it is a number. Loading `graph_view.php?action=preview` drops that stored value into a `SQL` `LIMIT` clause, and the database driver accepts stacked statements, so an extra `UPDATE` rewrites a row in the `poller_item` table. A final request to `graph_realtime.php?action=init` starts the realtime poller, which passes that row's command field to `PHP` `popen()` with no allowlist. Four failures line up: a numeric setting accepts text, stored values skip request validation, stacked queries are allowed, and the poller trusts a command string from the database.

The entry condition is the guest account. `Cacti` disables it by default (since `0.8.7`), so an administrator must have switched it on. With the guest account off, the unauthenticated chain does not apply — but `Cacti`'s `GHSA` covers the same user-setting validation flaw for a logged-in account with default `Normal User` permissions, which can reach administrator access and then operating system commands through intended features. Turning the guest account off is a mitigation, not a fix.

| `Field` | `Value` |
| --- | --- |
| `Flaw` | `4HTTP2ROOT` / `4HTTP2SHELL` — stored second-order `SQLi` from a guest session to command execution via the realtime poller (`CWE-89` + `CWE-78`) |
| `GHSA` | `GHSA-5x85-g4vc-gq53`, rated High, `CVSS 8.8` — for the authenticated variant of the same flaw |
| `CVE` | None assigned for this chain as of `29 Nov 2026` |
| `Affected` | `Cacti Core 1.2.31` with the guest account enabled (only version confirmed) |
| `Fixed` | `1.2.32` (forthcoming, not released as of `29 Nov 2026`); `1.2.31` maintenance patch `PR #9013`, commit `8910e2a` (merged `28 Nov 2026`) |
| `Exploitation` | `PoC` published `26 Nov 2026`; `watchTowr` captured active exploitation `27 Nov`, reported in-the-wild exploitation `29 Nov` |
| `CISA KEV` | Not listed as of `29 Nov 2026` |
| `Older versions` | `1.2.30` and earlier carry the separate `CVE-2026-39893` pre-auth `SQLi` (`CVSS 9.8`, fixed in `1.2.31`) |

## `Usage`

```bash
# grade a version string
python3 cacti_scanner.py --version "1.2.31"
python3 cacti_scanner.py --version "1.2.32"

# guest account confirmed off — a 1.2.31 install grades NOT-EXPOSED
# for the unauthenticated chain instead of VULNERABLE (a mitigation,
# not a fix: the GHSA's authenticated variant still applies)
python3 cacti_scanner.py --version "1.2.31" --guest-off

# a local install: version from include/cacti_version, plus the exact
# database and log checks for the chain's footprints
python3 cacti_scanner.py --local-dir /var/www/html/cacti

# a live site: login-page version footer, one plain GET to
# graph_view.php (does an anonymous visitor reach the graph page?),
# one plain GET to graph_realtime.php (is the realtime endpoint
# guest-reachable?)
python3 cacti_scanner.py --url https://cacti.example.com

# hunt an access log for the chain's three footprints, correlated by
# client IP within ten minutes
python3 cacti_scanner.py --version "1.2.31" --access-log /var/log/apache2/access.log

# a whole fleet at once
python3 cacti_scanner.py --inventory-json fleet.json

# machine output / the advisory summary
python3 cacti_scanner.py --version "1.2.31" --json
python3 cacti_scanner.py --list
```

`--url` `GET`s `/auth_login.php`, `/graph_view.php` and `/graph_realtime.php`, and nothing else. It never `POST`s, never passes parameters, and never attempts the profile write that starts the attack chain. `--access-log` greps for the three endpoint footprints — `POST auth_profile.php?action=update_data`, `graph_view.php?action=preview`, `graph_realtime.php?action=init` — and flags a client `IP` that hits all three within ten minutes, which is the public `PoC`'s footprint. `--local-dir` reads the version from `include/cacti_version` and prints the exact database checks (`guest_user` setting, non-numeric `preview_graphs_per_page` values in `settings_user`, unexpected `arg1` commands in `poller_item`) and the `cacti.log` check (`non-numeric value` warnings from `graph_view.php`), because the chain's footprints live in the database, not the filesystem.

Exit codes: `0` patched / no hits, `1` vulnerable or hits found, `2` unknown, `3` usage error.

## `Traps`

* The `ROOT` trap. `4HTTP2ROOT` promises root, but the commands run as the account running the `Cacti` web server and poller — usually `www-data` or `apache`. The researcher reached root in a lab where the whole stack ran as root. That is still a full compromise of the `Cacti` application context, and `Cacti` stores `SNMP` community strings, device logins and database credentials, so the box is a pivot into the management network. Do not downgrade the grade because it is "only" `www-data`.
* The `CVE` trap. Several write-ups tag this chain `CVE-2026-39893`. That `CVE` is a different, older flaw: a pre-authentication `SQL` injection in the `rfilter` request variable in `graph_view.php`, in `1.2.30` and earlier, fixed in `1.2.31`, `CVSS 9.8`. `Cacti`'s `GHSA` lists no `CVE` for the `4HTTP2ROOT` chain. This scanner follows `Cacti` and `Ubuntu` on the split, and grades `1.2.30` and earlier `VULNERABLE` on `CVE-2026-39893` while marking `4HTTP2ROOT` unconfirmed there.
* The authenticated-variant trap. `Cacti`'s `GHSA` frames the flaw as authenticated (`CVSS 8.8`): a logged-in `Normal User` reaches the same validation flaw. `watchTowr` demonstrates the unauthenticated guest path. Both are the same underlying flaw. Disabling the guest account closes the unauthenticated path only; a `1.2.31` box with the guest off still needs the maintenance patch.
* The patched-`1.2.31` trap. The maintenance-branch fix does not change the version string: a patched `1.2.31` branch still reports `Version 1.2.31` on the login page. The scanner cannot tell a patched `1.2.31` from an unpatched one from the outside, so `1.2.31` always grades `VULNERABLE` (or `NOT-EXPOSED` with `--guest-off`) and tells you to verify the patch, not the version string.
* The older-versions trap. Only `1.2.31` was tested for this chain; earlier versions are not confirmed either way. One write-up says builds with the same code are likely at risk. The scanner does not guess: `1.2.30` and earlier grade `VULNERABLE` on the confirmed `CVE-2026-39893`, with `4HTTP2ROOT` marked unconfirmed. Upgrade regardless.
* The bare-version trap. `Cacti` versions are three numbers; `1.2` with no patch number grades `UNKNOWN`, because `1.2.30` is vulnerable and `1.2.32` is fixed and the string does not say which it is.
* The version-hiding trap. The login page footer is the only public version source, and an install can hide it. `--url` then grades `UNKNOWN` and tells you to check Console > About or grade locally from `include/cacti_version`.
* The single-stage trap. Any one of the three log footprints alone is a weak signal: `graph_view.php?action=preview` is a normal guest action, and `graph_realtime.php?action=init` is a normal realtime-graph request. The chain is all three stages from one client within ten minutes. A single hit is listed, not graded as a break-in — but a full chain from one `IP` means the box was reached, so treat it as compromised: patch, disable the guest account, review `poller_item` and `settings_user` in the database, rotate stored device credentials, and review logs back to `26 Nov 2026`.
* The exploitation-timeline trap. Reports dated `27 Nov` said no exploitation had been reported; `watchTowr`'s `29 Nov` update says it captured active exploitation on `27 Nov`. This scanner follows the `29 Nov` update. The `PoC` was public from `26 Nov`, so assume the attack was scriptable from day one.
* The patch-is-not-enough trap. Patching closes the hole, it does not undo a break-in. The update stops new attacks but does not remove a poller row an attacker already rewrote. If the access log shows the full chain, or the database holds a non-numeric `preview_graphs_per_page` or an unexpected `poller_item` command, treat the server as compromised even after patching.

## `Tests`

```bash
python3 -m unittest discover -s tests -v
```

`32` tests: version parsing (including the bare-version trap), grading on every band (including the `1.2.31` confirmed band, the guest-off downgrade, and the `<=1.2.30` `CVE-2026-39893` band), mock-server `--url` probes (guest on, guest off, patched `1.2.32`, version hidden, no `Cacti`, unreachable), local installs (version file read, missing version file, database-check notes), access-log patterns (full chain within ten minutes, single stage, stages spread over hours, gzipped logs), inventory mode, and `CLI` exit codes.

## `Sources`

* `watchTowr Labs`, `4HTTP2ROOT` advisory / `FAQ` (`26 Nov 2026`, updated `29 Nov` — primary source for the chain, the guest precondition, and the exploitation timeline: active exploitation captured `27 Nov`, in-the-wild exploitation reported `29 Nov`)
* `The Hacker News`, "Unpatched Cacti Zero-Day Enables RCE in Just Four HTTP Requests via Guest Access" (`27 Nov 2026`, updated with the fix — primary source for the four failures, the patch commits `8910e2a` / `49fd19b5`, and the `1.2.32` plan)
* `BleepingComputer` (`27 Nov 2026` — corroborates the `PoC`, the guest precondition, and the vendor confirming the fix merged into the `1.2.31` maintenance branch)
* `Cacti`, `GHSA-5x85-g4vc-gq53` (`29 Nov 2026` — versions through `1.2.31` affected, `CVSS 8.8` for the authenticated variant, `1.2.31` maintenance patch documented, fix in forthcoming `1.2.32`; lists no `CVE` for this flaw)
* `Ostorlab`, "Cacti 4HTTP2SHELL: Unauthenticated RCE in Four Requests" (`29 Nov 2026` — corroborates the patch commit, `PR #9013`, that only `1.2.31` was tested, and that the chain is not in `CISA KEV`)
* `Ubuntu` / `Checkmarx`, `CVE-2026-39893` (`1.2.30` and prior, `rfilter` `RLIKE` `SQLi`, `CVSS 9.8`, fixed in `1.2.31` — the older flaw this scanner grades `<=1.2.30` on)
* `Threadlinqs`, "Cacti 4HTTP2ROOT Zero-Day Guest SQLi: Detection & IOCs" (`27 Nov 2026` — the `Splunk`/`KQL`/`Sigma` log-correlation rules this scanner's access-log hunt mirrors; note it mislabels the chain `CVE-2026-39893`, which this scanner does not follow)
* `Cacti` source, `1.2.31` tag (`auth_login.php` line 886 renders `Version %s` in the `versionInfo` footer; `graph_view.php` and `graph_realtime.php` both set `$guest_account = true` before auth — the fingerprint and guest checks this scanner relies on)

Where sources disagree, this scanner follows the vendor advisory and says so. The live disagreements are the `CVE` label (`Threadlinqs` tags the chain `CVE-2026-39893`; `Cacti`'s `GHSA` lists no `CVE`, and `CVE-2026-39893` is the older `rfilter` flaw), the privilege (`4HTTP2ROOT` vs commands as the web/poller user), and the exploitation date (no reports as of `27 Nov` vs `watchTowr` capturing exploitation on `27 Nov` and reporting it `29 Nov` — this scanner follows the `29 Nov` update).

## `Related work`

No public scanner was indexed for this flaw as of `29 Nov 2026`. The public detection coverage so far is log-correlation rules (`Splunk`/`KQL`/`Sigma` from `Threadlinqs` and others) and vendor/playbook write-ups; this scanner is the open, standalone counterpart: version grading against the fix table with the patched-`1.2.31` trap stated plainly, guest-exposure fingerprinting of a live site from public reads, and the access-log chain hunt — all without sending exploit traffic. No `foxcornlab` scanner covered `Cacti` before this one.

## `Thanks to`

* `ek0ms savi0r` — for finding the chain and publishing the write-up and proof of concept
* `watchTowr Labs` — for the same-day `FAQ`, the exploitation telemetry, and the `29 Nov` in-the-wild update
* `The Cacti Group` — for merging the maintenance-branch fix within two days and publishing the `GHSA` with the patch documented plainly
* `Md. Amdadul Bari Imad` — credited with independently reporting the `SQL` injection flaw on `19 Nov 2026`

Educational and defensive use only. This tool detects exposure, it does not exploit anything. If you run `Cacti 1.2.31`, disable the guest account now, apply the `1.2.31` maintenance patch (`PR #9013`) or upgrade to `1.2.32` when it ships — then hunt, because the actor was probing before the patch existed and the update does not remove a poller row they already rewrote.

> Research by `Vineeth Kumar` (`foxcornlab`). Found a bug or want a feature, open an `issue`.
