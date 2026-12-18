# OPNsense Suricata2Cape

An **OPNsense** plugin that takes files **Suricata** extracted from traffic (file-store) and automatically submits them for analysis to a **CAPE (CAPEv2)** sandbox. Legacy Cuckoo 2.x is still supported through a setting.

This is a rework of the Suricata2Cuckoo plugin. **Internal names are unchanged** (`suricata2cuckoo`: paths, service, `config.xml` keys) so existing installs keep working. What is new is the visible naming (menu, docs) and the behaviour described below.

Russian version: [README.ru.md](README.ru.md).

## How it works

1. The plugin generates Suricata `file-extract.rules` for the chosen protocols and extensions and hooks them into IDS.
2. Suricata writes extracted files to `file-store` (hash names, no extension).
3. The `suricata2cuckoo.pl` daemon watches that folder and calls the sandbox API for every new file (`POST /apiv2/tasks/create/file/`).
4. The file is analysed in a CAPE guest VM using the configured network route (default `inetsim`).

## Changes compared with Suricata2Cuckoo

| Topic | Before (Cuckoo 2.x) | Now (CAPE) |
|---|---|---|
| API base | `http://host:8090` | `http://host:8000/apiv2` |
| Request path | `/tasks/create/file` | `/tasks/create/file/` (trailing slash: Django may redirect and drop the POST body otherwise) |
| Auth header | `Authorization: Bearer …` | `Authorization: Token …` |
| Network route | not sent | `route` parameter (default `inetsim`) |
| Task options | none | `options` parameter |
| Analysis package | unknown types became `exe` | unknown types are sent **without** a package; CAPE detects the type itself |
| Machine name | required | optional (empty = any) |
| API reply | only HTTP status | JSON is parsed too: CAPE can answer HTTP 200 with `"error": true` |

Also fixed: the regex for old `.doc` files (`Composite Document File V\d`) had a stray backslash and never matched; temp files now use unique directories and are always removed.

## CAPE side requirements

`conf/api.conf`:

- `[filecreate] enabled = yes` (default);
- if you use a token: `token_auth_enabled = yes` in `[api]`. Create a token with  
  `sudo -u cape uv run --no-sync python manage.py drf_create_token <user>` (run in `web`)  
  or `curl -d "username=U&password=P" http://HOST:8000/apiv2/api-token-auth/`;
- watch the rate limits (`ratelimit`, `rps`/`rpm` in `[filecreate]`): a busy Suricata can exceed them.

`conf/routing.conf` for the `inetsim` route:

- `[inetsim] enabled = yes` plus `server`, `interface` and, if needed, `dnsport` and `ports`;
- `cape-rooter` running (as root) and INetSim running at the configured address.

> **Default route caveat.** `enabled = yes` under `[inetsim]` only *allows* that route; it does not make it the default. With no `route` in the request CAPE uses `[routing] route` (shipped as `none`: the guest has no network). The plugin sends `route=inetsim` by default, so it does not depend on that global value.

## Installation on OPNsense

As root on the firewall.

**1. Daemon dependencies**

```sh
pkg update
pkg install -y p5-libwww p5-HTTP-Message p5-XML-XPath p5-File-LibMagic
# for https:// API URLs:
pkg install -y p5-LWP-Protocol-https
```

(`JSON::PP` and `File::Temp` ship with Perl.)

**2. Copy the plugin and run the installer**

```sh
scp -r OPNsenseSuricata2Cape root@FIREWALL:/root/
ssh root@FIREWALL
cd /root/OPNsenseSuricata2Cape && sh ./dev-install.sh
```

(Git alternative: `REPO_URL=https://github.com/YOU/REPO.git sh ./dev-install.sh`.)

On an existing install saved settings are kept and **new fields get defaults**. The old API URL stays, so set the sandbox type and URL by hand.

**3. GUI**

1. **Services → Intrusion Detection → Settings**: enable IDS, pick interfaces, Apply.
2. **Services → Intrusion Detection → Administration → Logging**: enable *eve syslog output* and *eve HTTP logging*, Apply (the plugin does not toggle these).
3. **Services → Suricata2Cape**: enable, set protocols and extensions and the sandbox fields, Apply.

## Sandbox settings

| Field | Value |
|---|---|
| Sandbox type | `CAPEv2` (default) or `Cuckoo 2.x (legacy)` |
| Sandbox API URL | CAPE: `http://HOST:8000/apiv2`. Cuckoo 2.x: `http://HOST:8090` |
| Sandbox API Token | optional; for CAPE only needed if `token_auth_enabled` is on |
| Sandbox machine (label) | VM label from the CAPE machinery config (e.g. `kvm.conf`); empty = any |
| Analysis network route | `inetsim` (default), `internet`, `tor`, `none`, `drop` or a VPN name. Empty = default from `routing.conf` |
| Extra task options | comma-separated `options`, e.g. `timeout=120,enforce_timeout=1` |

> **Be careful with `internet`.** Files arrive automatically from real traffic and that route lets malware reach the real network. `inetsim` is the recommended choice for an automatic feed.

## File type detection

Suricata stores files under hash names without an extension. The daemon detects the type from content (libmagic) and uploads a copy named `sample.exe`, `sample.dll`, `sample.doc`, `sample.pdf`, … Unknown types are uploaded as `sample.bin` **without** `package` so CAPE chooses how to run them. CAPE has no `php` package, so PHP scripts are sent without one as well.

## Checking and logs

Main log: `tail -f /var/log/suricata2cuckoo-events.log`. Healthy lines:

```
Submitting /var/log/suricata/filestore/ab/… as sample.exe (package=exe, route=inetsim, flavor=cape) to http://…/apiv2/tasks/create/file/
Sandbox API OK for …: {"error": false, "data": {"task_ids": [12]}}
```

Manual API check:

```sh
curl -H "Authorization: Token YOUR_TOKEN" \
     -F file=@test.exe -F route=inetsim \
     http://HOST:8000/apiv2/tasks/create/file/
```

Status report: `sh /usr/local/opnsense/scripts/OPNsense/Suricata2Cuckoo/diagnose.sh`.

## Troubleshooting

| Log symptom | Cause |
|---|---|
| `404 Not Found` | wrong URL: CAPE needs `…:8000/apiv2`, not `:8090` |
| `401`/`403` | token missing or `token_auth_enabled` is off |
| `Sandbox API rejected …` on HTTP 200 | CAPE accepted the request but refused the task (reason is printed: API disabled, unknown VM or route, rate limit) |
| analysis runs but the guest has no network | empty `route` while `routing.conf` says `none`; or `inetsim` not configured / `cape-rooter` not running |
| no files appear | *eve syslog* / *eve HTTP* not enabled in IDS, or Apply not pressed in Suricata2Cape |

## Paths

| Purpose | Path |
|---|---|
| Extraction rules | `/usr/local/etc/suricata/rules/file-extract.rules` |
| Suricata file-store | `/var/log/suricata/filestore/` |
| Daemon config | `/usr/local/etc/suricata2cuckoo/suricata2cuckoo.conf` |
| Daemon event log | `/var/log/suricata2cuckoo-events.log` |

Reserved local SID range: 1000001–1000999.

## Test status

The daemon was tested against a mock server imitating the CAPE API (trailing-slash URL, `Token` header, `package`/`route`/`options`/`machine` fields, `"error": true` handling, legacy Cuckoo mode). The full cycle against a real CAPE and a live OPNsense has **not** been run yet; verify it on first install.
