# OPNsense Suricata2Cape

An **OPNsense** plugin that takes files **Suricata** extracted from traffic (file-store) and automatically submits them for analysis to a **CAPE (CAPEv2)** sandbox.

This is a rework of the Suricata2Cuckoo plugin. **Internal names are unchanged** (`suricata2cuckoo`: paths, service, `config.xml` keys) so existing installs keep working. What is new is the visible naming (menu, docs) and the behaviour described below.

Russian version: [README.ru.md](README.ru.md).

## How it works

1. The plugin generates Suricata `file-extract.rules` for the chosen protocols and extensions and hooks them into IDS.
2. Suricata writes extracted files to `file-store` (hash names, no extension).
3. The `suricata2cuckoo.pl` daemon watches that folder and sends every new file to the CAPE API (`POST /apiv2/tasks/create/file/`).
4. CAPE analyses the file in a guest VM using the configured network route (default `inetsim`, i.e. no real internet).

## Changes compared with Suricata2Cuckoo

| Topic | Before (Cuckoo 2.x) | Now (CAPE) |
|---|---|---|
| API base | `http://host:8090` | `http://host:PORT/apiv2` |
| Request path | `/tasks/create/file` | `/tasks/create/file/` (trailing slash: otherwise Django redirects and drops the POST body) |
| Auth header | `Authorization: Bearer …` | `Authorization: Token …` (token of a CAPE service user) |
| Network route | not sent | `route` field (default `inetsim`) |
| Task options | none | `options` field; `timeout`, `enforce_timeout`, `priority` in it are sent to CAPE as separate task fields |
| Analysis package | unknown types became `exe` | unknown types and HTML are sent **without** a package: CAPE chooses |
| Machine name | required | optional (empty = any) |
| API reply | only HTTP status | JSON is parsed too: CAPE can answer HTTP 200 with `"error": true` |
| Failed submission | file was lost | when CAPE is unavailable (5xx, 408, 429, connection errors) the daemon retries: after 30 s, then doubling up to 15 min, for about 6 hours |

Also fixed: the regex for old `.doc` files (`Composite Document File V\d`) never matched; temp files use unique directories and are always removed; settings are escaped in the daemon config; after Apply the config holding the token is readable by root only (0600).

## Network layout

```
OPNsense ──(HTTP, port 8000, API token)──► CAPE web/API 0.0.0.0:8000
Users on the subnet ──(login and password)──► the same web interface
```

The CAPE web interface is open to the subnet but protected by a password, and the API is protected by tokens. Both are needed: CAPE protects its web interface and its API separately. With only the web password, the API (`/apiv2/…`) still lets anyone read reports and download files the malware dropped and process dumps, with no login at all.

| Who | How they log in |
|---|---|
| A person in a browser | login and password (`[web_auth]` in `web.conf`) |
| OPNsense | token of a service user `opnsense` that has no password (`token_auth_enabled` in `api.conf`) |

The connection is plain HTTP: the password and token are visible to anyone sniffing traffic on that subnet.

Agree OPNsense → CAPE:8000 access with your network administrators and open it on any routers in between. The CAPE guest VM cannot reach port 8000 as long as its traffic to the host is firewalled (in our setup that is the `cape-guard` service).

## Installation

### 1. CAPE host: password and tokens

Commands run on the CAPE host (Ubuntu 24.04, CAPE in `/opt/CAPEv2`, `uv` tool). Back up the configs first: `sudo cp -a /opt/CAPEv2/conf /root/cape-conf-backup-$(date +%F)`.

**1. Web login.** In `/opt/CAPEv2/conf/web.conf`, section `[web_auth]`:

```ini
[web_auth]
enabled = yes
```

In the same file, section `[registration]`, turn off email confirmation. It is on by default (`email_confirmation = yes`), and without mail configured CAPE asks to verify an address after login and lets you go no further:

```ini
[registration]
enabled = no
email_required = no
email_confirmation = no
```

`enabled = no` keeps self sign-up on the site off: the administrator creates users.

**2. API tokens.** In `/opt/CAPEv2/conf/api.conf`, section `[api]`:

```ini
[api]
ratelimit = no
token_auth_enabled = yes
```

`ratelimit = no` is required: with tokens on, CAPE otherwise limits every user to 5 requests a minute (`default_user_ratelimit`). That limit would also hit web pages that poll the API every few seconds and the stream of files from OPNsense.

**3. Users.** From the web folder, as the `cape` user:

```bash
cd /opt/CAPEv2/web

# user tables in the web database (a fresh CAPE install does not have them yet;
# without this step: "no such table: auth_user"). Safe to run again.
sudo -u cape uv run --no-sync python manage.py migrate

# admin for browser login (asks for name, email and password)
sudo -u cape uv run --no-sync python manage.py createsuperuser

# service user for OPNsense: no password, cannot log in to the browser
sudo -u cape uv run --no-sync python manage.py shell -c "from django.contrib.auth.models import User; User.objects.create_user('opnsense')"

# its token: printed on screen, keep it for the plugin settings
sudo -u cape uv run --no-sync python manage.py drf_create_token opnsense
```

To replace the token: `drf_create_token -r opnsense` (the old one stops working at once).

**4. The address CAPE listens on.** The stock `cape-web` service listens on `0.0.0.0:8000`, i.e. the whole network (`GRANIAN_HOST=0.0.0.0` in `systemd/cape-web.service`). So do steps 1–3 in any case: without them CAPE is open to the whole network with no password.

```bash
ss -lnt | grep ':8000 '
```

Expect `0.0.0.0:8000`. There may be several lines, one per worker process (`GRANIAN_WORKERS`, 4 by default): that is normal.

If it shows `127.0.0.1:8000`, the address is overridden in `/opt/CAPEv2/custom/conf/cape-web.env` or `/opt/CAPEv2/conf/cape-web.env`. Remove the `GRANIAN_HOST=…` line there (or set `GRANIAN_HOST=0.0.0.0`) and run `sudo systemctl restart cape-web`.

**5. Check.** In a browser on another computer on the subnet, `http://CAPE_ADDRESS:8000` must show a login page. Open any report by direct link in a private window, `http://CAPE_ADDRESS:8000/analysis/1/`: it must ask for a login too.

From OPNsense (requests without a file, no task is created):

```sh
# no token: must be refused
curl -s -m 10 -w '\nHTTP %{http_code}\n' -X POST http://CAPE_ADDRESS:8000/apiv2/tasks/create/file/
# with the token: must fail with "No file was submitted"
curl -s -m 10 -w '\nHTTP %{http_code}\n' -X POST -H "Authorization: Token TOKEN" http://CAPE_ADDRESS:8000/apiv2/tasks/create/file/
```

| Reply | Meaning |
|---|---|
| no token: `Authentication credentials were not provided` (or a similar refusal); with token: `{"error": true, "error_value": "No file was submitted"}` | everything works |
| no token also says `No file was submitted` | tokens are not on: check `api.conf` and restart `cape-web` |
| with token: `Invalid token` | the token was copied wrong |
| `HTTP 000` | no connection: port 8000 is blocked on OPNsense itself (add a pass rule for TCP 8000 to the CAPE address), on a router on the path, or `cape-web` does not listen on `0.0.0.0` |

### 2. OPNsense: install the plugin

**One command** (as root on the OPNsense console, needs access to github.com):

```sh
fetch -o - https://raw.githubusercontent.com/kolixxx/Opnsense-Suricata2Cape-Plugin/v0.2.2/install.sh | sh
```

It downloads the installer of release `v0.2.2`, which installs the Perl dependencies with `pkg`, downloads the archive of the same release from GitHub and installs the plugin files from it (steps 2a and 2b below). The link is pinned to a release, not to the `main` branch: repository changes do not reach the firewall until you change the version in the link. To read the installer first: `fetch -o - https://raw.githubusercontent.com/kolixxx/Opnsense-Suricata2Cape-Plugin/v0.2.2/install.sh | less`.

**Manually**, steps 2a and 2b do the same.

#### 2a. Manually: daemon dependencies

As root on OPNsense:

```sh
pkg update
pkg install -y p5-libwww p5-HTTP-Message p5-XML-XPath p5-File-LibMagic
```

`p5-LWP-Protocol-https` is needed only if the API URL starts with `https://`. `JSON::PP` and `File::Temp` ship with Perl. If a package is missing from the OPNsense repository (`pkg search p5-File-LibMagic`), the daemon also works without `File::LibMagic`: it does not detect the file type then, and CAPE chooses how to run the file.

Check:

```sh
perl -MLWP::UserAgent -MHTTP::Request::Common -MXML::XPath -MJSON::PP -e 'print "ok\n"'
```

#### 2b. Manually: plugin files

Download the release archive from the repository's Releases page or copy the `OPNsenseSuricata2Cape` folder to `/root/` on OPNsense (e.g. `scp -r OPNsenseSuricata2Cape root@OPNSENSE:/root/`; SSH must be enabled under **System → Settings → Administration → Secure Shell**). The files must keep LF line endings: do not open and save them in Windows Notepad.

Then as root:

```sh
cd /root/OPNsenseSuricata2Cape

# 1) GUI, model, template, configd and daemon files
cp -a src/opnsense/* /usr/local/opnsense/
cp -a src/etc/* /usr/local/etc/

# 2) execute permissions
chmod 0755 /usr/local/etc/rc.d/suricata2cuckoo \
           /usr/local/etc/suricata2cuckoo/suricata2cuckoo.pl \
           /usr/local/opnsense/scripts/OPNsense/Suricata2Cuckoo/apply.php \
           /usr/local/opnsense/scripts/OPNsense/Suricata2Cuckoo/ensure_config_defaults.php \
           /usr/local/opnsense/scripts/OPNsense/Suricata2Cuckoo/diagnose.sh

# 3) configd picks up the new actions, menu and GUI are reloaded
service configd restart
rm -f /tmp/opnsense_menu_cache.xml /usr/local/opnsense/mvc/app/cache/*.php

# 4) defaults in config.xml and the first daemon config
/usr/local/opnsense/scripts/OPNsense/Suricata2Cuckoo/ensure_config_defaults.php
configctl template reload OPNsense/Suricata2Cuckoo
ls -l /usr/local/etc/suricata2cuckoo/suricata2cuckoo.conf
```

`sh dev-install.sh` from this folder does the same (git variant: `REPO_URL=https://github.com/kolixxx/Opnsense-Suricata2Cape-Plugin.git sh ./dev-install.sh`).

If the plugin was installed before, its saved settings are kept and new fields get defaults (see "Updating").

### 3. OPNsense: GUI configuration

1. **Services → Intrusion Detection → Administration → Settings**: enable IDS, pick interfaces, Apply.
2. Same place, **Logging**: enable *eve syslog output* and *eve HTTP logging*, Apply (the plugin does not toggle these two).
3. **Services → Suricata2Cape**: fill in the fields (table below), enable the plugin, click **Apply**.

On Apply the plugin writes Suricata's `file-extract.rules` and `custom.yaml`, enables file output and file-store in the IDS settings, restarts Suricata and the daemon and enables the daemon at boot (`suricata2cuckoo_enable=YES`). If you change IDS settings later, click Apply in Suricata2Cape again.

## Sandbox settings

| Field | Value |
|---|---|
| Sandbox API URL | `http://CAPE_ADDRESS:8000/apiv2` |
| Sandbox API Token | token of the `opnsense` user from step 1 (`drf_create_token`) |
| Sandbox machine (label) | VM label from CAPE's config (`kvm.conf`), e.g. `win10`; empty = any suitable |
| Analysis network route | `inetsim` (default). Empty = default route from CAPE's `routing.conf` |
| Extra task options | comma separated, e.g. `timeout=120,enforce_timeout=1`. `timeout`, `enforce_timeout`, `priority` become separate task fields, the rest goes into `options` as is |

> **Do not use the `internet` route.** Files arrive from real traffic automatically, and that route lets malware out to the real network.

## Choosing protocols and extensions

CAPE analyses one file at a time, about 5 minutes each, so roughly 12 files an hour. Start with one interface, the `http` protocol and a short extension list.

The Windows guest must be able to open the file. Without Microsoft Office, `doc`/`docx`/`xls` files, and without a PDF viewer, `pdf` files will not be analysed meaningfully: the package starts but nothing opens the file. With a plain Windows guest a sensible list is `exe,dll,msi,zip`.

Watch disk space on the CAPE host: when it runs low (`freespace` in CAPE's `cuckoo.conf`) CAPE stops starting analyses.

## How the file type is detected

Suricata stores files under hash names without an extension. The daemon detects the type from the content (libmagic) and copies the file to a temp file with a matching extension (`sample.exe`, `sample.dll`, `sample.doc`, `sample.pdf`, etc.). For HTML, PHP and unknown types **no** package is sent and CAPE chooses how to run the file.

## Checks and logs

Daemon log: `tail -f /var/log/suricata2cuckoo-events.log`. Normal lines:

```
Submitting /var/log/suricata/filestore/ab/… as sample.exe (package=exe, route=inetsim) to http://…/apiv2/tasks/create/file/
Sandbox API OK for …: {"error": false, "data": {"task_ids": [12], …}}
```

When CAPE is unavailable: `Sandbox API failed for …: 500 … (will retry)`, after all attempts `Giving up on …`.

Service state: `service suricata2cuckoo status`. Startup errors: `/var/log/suricata2cuckoo.log`. Summary report: `sh /usr/local/opnsense/scripts/OPNsense/Suricata2Cuckoo/diagnose.sh`.

Full cycle: download a harmless file with a listed extension through a monitored interface, watch the daemon log, then the task page in the CAPE web interface.

## Troubleshooting

| Log symptom | Cause |
|---|---|
| `401` or `403` | the token is missing, wrong or was regenerated (`drf_create_token -r`) |
| `404 Not Found` | wrong API URL: use `…:8000/apiv2` |
| `500 Can't connect …` (will retry) | CAPE is down, `cape-web` is not running or port 8000 is blocked on the path |
| `Sandbox API rejected …` with HTTP 200 | CAPE accepted the request but refused the task (reason in the text: no such VM, route, etc.) |
| analysis runs but the guest has no network | the route is empty and CAPE's `routing.conf` says `none`; or INetSim or `cape-rooter` is not running |
| no files in file-store | *eve syslog* / *eve HTTP* not enabled, Apply not clicked in Suricata2Cape, traffic does not pass the selected interface |

## Paths

| Purpose | Path |
|---|---|
| Extraction rules | `/usr/local/etc/suricata/rules/file-extract.rules` |
| Suricata config override | `/usr/local/etc/suricata/custom.yaml` |
| Suricata file-store | `/var/log/suricata/filestore/` |
| Daemon config | `/usr/local/etc/suricata2cuckoo/suricata2cuckoo.conf` |
| Daemon log | `/var/log/suricata2cuckoo-events.log` |

Reserved SID range: 1000001–1000999.

## Updating

New versions are published as releases on the Releases page. To update, run the installer of the release you want (as root on OPNsense):

```sh
fetch -o - https://raw.githubusercontent.com/kolixxx/Opnsense-Suricata2Cape-Plugin/v0.2.2/install.sh | sh
```

The installer overwrites the plugin files. Your settings in `config.xml` are kept; new fields get defaults. Then:

1. reload **Services → Suricata2Cape** in the browser (Ctrl+F5), check the fields and click **Apply**: this restarts the daemon with the new code;
2. check the daemon: `service suricata2cuckoo status`, log `/var/log/suricata2cuckoo-events.log`.

## Uninstall

On OPNsense: untick the plugin in **Services → Suricata2Cape** and click Apply (the service stops and is disabled at boot). Then as root:

```sh
rm -rf /usr/local/etc/suricata2cuckoo /usr/local/etc/rc.d/suricata2cuckoo \
       /usr/local/etc/configd/actions.d/actions_suricata2cuckoo.conf \
       /usr/local/opnsense/service/conf/actions.d/actions_suricata2cuckoo.conf \
       /usr/local/opnsense/mvc/app/*/OPNsense/Suricata2Cuckoo \
       /usr/local/opnsense/scripts/OPNsense/Suricata2Cuckoo \
       /usr/local/opnsense/service/templates/OPNsense/Suricata2Cuckoo \
       /usr/local/etc/suricata/rules/file-extract.rules
sysrc -x suricata2cuckoo_enable
service configd restart
rm -f /tmp/opnsense_menu_cache.xml
```

The plugin settings and the `file-extract.rules` entry in the IDS rule list stay in `config.xml`. On CAPE, delete the service user and its token: `cd /opt/CAPEv2/web && sudo -u cape uv run --no-sync python manage.py shell -c "from django.contrib.auth.models import User; User.objects.filter(username='opnsense').delete()"`.

## Test status

The daemon was tested against a fake server mimicking the CAPE API: path with trailing slash, `Token` header, `package`/`route`/`options`/`timeout`/`enforce_timeout` fields, HTML sent without a package, retry after an HTTP 500. The full cycle with a real CAPE and a live OPNsense has **not been run yet**.
