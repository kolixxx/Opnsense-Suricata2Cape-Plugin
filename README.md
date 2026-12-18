# OPNsense Suricata2Cape

An **OPNsense** plugin that takes files **Suricata** extracted from traffic (file-store) and automatically submits them for analysis to a **CAPE (CAPEv2)** sandbox. Legacy Cuckoo 2.x is still supported through a setting.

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
| Auth header | `Authorization: Bearer …` | `Authorization: Token …` (only if CAPE has tokens enabled) |
| Network route | not sent | `route` field (default `inetsim`) |
| Task options | none | `options` field; `timeout`, `enforce_timeout`, `priority` in it are sent to CAPE as separate task fields |
| Analysis package | unknown types became `exe` | unknown types and HTML are sent **without** a package: CAPE chooses |
| Machine name | required | optional (empty = any) |
| API reply | only HTTP status | JSON is parsed too: CAPE can answer HTTP 200 with `"error": true` |
| Failed submission | file was lost | when CAPE is unavailable (5xx, 408, 429, connection errors) the daemon retries: after 30 s, then doubling up to 15 min, for about 6 hours |

Also fixed: the regex for old `.doc` files (`Composite Document File V\d`) never matched; temp files use unique directories and are always removed; settings are escaped in the daemon config; after Apply the config holding the token is readable by root only (0600).

## Network layout

```
OPNsense ──(TCP, port 8001)──► CAPE host: nginx :8001 ──► CAPE web/API 127.0.0.1:8000
```

The CAPE web interface listens on `127.0.0.1:8000` only and is not exposed. The network sees a single nginx on port 8001 that:

- passes only `POST /apiv2/tasks/create/file/` (and `/tasks/create/url/` for CapeMX);
- accepts only listed addresses (the address OPNsense uses to reach CAPE);
- answers 403 to everything else.

So there is no need to enable API tokens in CAPE. Enabling `token_auth_enabled` in CAPE also turns on a 5 requests/minute limit (`default_user_ratelimit`) and requires login for web pages that call the API.

Agree OPNsense → CAPE:8001 access with your network administrators and open it on any routers in between.

## Installation

### 1. CAPE host: allow OPNsense to submit tasks

Commands run on the CAPE host (Ubuntu 24.04).

Find the address OPNsense uses to reach CAPE. On OPNsense:

```sh
route -n get CAPE_ADDRESS | grep interface    # interface, e.g. em2
ifconfig em2 | grep 'inet '                   # its address, e.g. 10.200.1.1
```

With NAT in between CAPE sees another address; the check below shows it.

**Install nginx.** The service is masked during installation: the stock nginx site listens on port 80, which INetSim already holds on the CAPE host, and the install would fail to start nginx.

```bash
sudo systemctl mask nginx
sudo apt update
sudo apt install -y nginx
sudo rm -f /etc/nginx/sites-enabled/default
```

If `apt` still reports that it could not start nginx, carry on: it will start once the stock site is removed.

**Create the site** `/etc/nginx/sites-available/cape-api`, e.g. `sudo nano /etc/nginx/sites-available/cape-api`. Put the OPNsense address in the `allow` line:

```nginx
# CAPE task submission only, and only for the listed addresses.
server {
    listen 8001;
    server_name _;
    client_max_body_size 256m;
    access_log /var/log/nginx/cape-api.access.log;
    error_log  /var/log/nginx/cape-api.error.log;

    allow 10.200.1.1;     # OPNsense
    deny  all;

    location = /apiv2/tasks/create/file/ {
        limit_except POST { deny all; }
        proxy_pass http://127.0.0.1:8000;
        proxy_read_timeout 300s;
    }
    location = /apiv2/tasks/create/url/ {
        limit_except POST { deny all; }
        proxy_pass http://127.0.0.1:8000;
        proxy_read_timeout 300s;
    }
    location / { return 403; }
}
```

**Enable the site and start nginx:**

```bash
sudo ln -s /etc/nginx/sites-available/cape-api /etc/nginx/sites-enabled/cape-api
sudo nginx -t
sudo systemctl unmask nginx
sudo systemctl enable --now nginx
ss -lnt | grep -E ':8000 |:8001 '
```

Expect `127.0.0.1:8000` (CAPE) and `0.0.0.0:8001` (nginx). The guest VM cannot reach port 8001 as long as its traffic to the host is firewalled (in our setup that is the `cape-guard` service).

**Check from OPNsense** (a request without a file, no task is created):

```sh
curl -s -m 10 -X POST http://CAPE_ADDRESS:8001/apiv2/tasks/create/file/; echo
```

| Reply | Meaning |
|---|---|
| `{"error": true, "error_value": "No file was submitted"}` | everything works |
| `403 Forbidden` page | the address is not in `allow`. The real client address: `sudo tail -3 /var/log/nginx/cape-api.error.log` on CAPE; add it and run `sudo systemctl reload nginx` |
| nothing, timeout | port 8001 is blocked somewhere on the path (router, firewall) |

### 2. OPNsense: install the plugin

**One command** (as root on the OPNsense console, needs access to github.com):

```sh
fetch -o - https://raw.githubusercontent.com/kolixxx/Opnsense-Suricata2Cape-Plugin/v0.2.0/install.sh | sh
```

It downloads the installer of release `v0.2.0`, which installs the Perl dependencies with `pkg`, downloads the archive of the same release from GitHub and installs the plugin files from it (steps 2a and 2b below). The link is pinned to a release, not to the `main` branch: repository changes do not reach the firewall until you change the version in the link. To read the installer first: `fetch -o - https://raw.githubusercontent.com/kolixxx/Opnsense-Suricata2Cape-Plugin/v0.2.0/install.sh | less`.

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

If the plugin was installed before, its saved settings are kept and new fields get defaults. The API URL and sandbox type stay as they were: change them in the GUI.

### 3. OPNsense: GUI configuration

1. **Services → Intrusion Detection → Administration → Settings**: enable IDS, pick interfaces, Apply.
2. Same place, **Logging**: enable *eve syslog output* and *eve HTTP logging*, Apply (the plugin does not toggle these two).
3. **Services → Suricata2Cape**: fill in the fields (table below), enable the plugin, click **Apply**.

On Apply the plugin writes Suricata's `file-extract.rules` and `custom.yaml`, enables file output and file-store in the IDS settings, restarts Suricata and the daemon and enables the daemon at boot (`suricata2cuckoo_enable=YES`). If you change IDS settings later, click Apply in Suricata2Cape again.

## Sandbox settings

| Field | Value |
|---|---|
| Sandbox type | `CAPEv2` (default) or `Cuckoo 2.x (legacy)` |
| Sandbox API URL | `http://CAPE_ADDRESS:8001/apiv2` (through nginx, see above). Cuckoo 2.x: `http://HOST:8090` |
| Sandbox API Token | empty. Needed only if CAPE has `token_auth_enabled` |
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
Submitting /var/log/suricata/filestore/ab/… as sample.exe (package=exe, route=inetsim, flavor=cape) to http://…/apiv2/tasks/create/file/
Sandbox API OK for …: {"error": false, "data": {"task_ids": [12], …}}
```

When CAPE is unavailable: `Sandbox API failed for …: 500 … (will retry)`, after all attempts `Giving up on …`.

Service state: `service suricata2cuckoo status`. Startup errors: `/var/log/suricata2cuckoo.log`. Summary report: `sh /usr/local/opnsense/scripts/OPNsense/Suricata2Cuckoo/diagnose.sh`.

Full cycle: download a harmless file with a listed extension through a monitored interface, watch the daemon log, then the task page in the CAPE web interface.

## Troubleshooting

| Log symptom | Cause |
|---|---|
| `403 Forbidden` | the OPNsense address is not in `allow` in nginx on CAPE |
| `404 Not Found` | wrong API URL: use `…:8001/apiv2` |
| `500 Can't connect …` (will retry) | CAPE is down, nginx is not running or port 8001 is blocked on the path |
| `401` | CAPE has tokens enabled and the token is missing or wrong |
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

The plugin settings and the `file-extract.rules` entry in the IDS rule list stay in `config.xml`. On CAPE: `sudo rm /etc/nginx/sites-enabled/cape-api && sudo systemctl reload nginx`.

## Test status

The daemon was tested against a fake server mimicking the CAPE API: path with trailing slash, `Token` header, `package`/`route`/`options`/`timeout`/`enforce_timeout` fields, HTML sent without a package, retry after an HTTP 500. The full cycle with a real CAPE and a live OPNsense has **not been run yet**.
