# OPNsense Suricata2Cape

Плагин для **OPNsense**: берёт файлы, которые **Suricata** вытащила из трафика (file-store), и автоматически отправляет их на анализ в песочницу **CAPE (CAPEv2)**. Старая Cuckoo 2.x тоже поддерживается, это выбирается настройкой.

Это переработка плагина Suricata2Cuckoo. **Внутренние имена остались прежними** (`suricata2cuckoo`: пути, служба, имена настроек в `config.xml`), чтобы не ломать уже установленные копии. Новое только в видимых названиях (меню, документация) и в поведении, описанном ниже.

## Как это работает

1. Плагин строит правила Suricata `file-extract.rules` по выбранным протоколам и расширениям и подключает их к IDS.
2. Suricata сохраняет файлы в `file-store` (имена там хэши, без расширения).
3. Демон `suricata2cuckoo.pl` следит за этой папкой и для каждого нового файла вызывает API песочницы (`POST /apiv2/tasks/create/file/`).
4. Файл анализируется в гостевой ВМ CAPE с заданным маршрутом сети (по умолчанию `inetsim`).

## Что изменилось по сравнению с Suricata2Cuckoo

| Тема | Было (Cuckoo 2.x) | Стало (CAPE) |
|---|---|---|
| Адрес API | `http://host:8090` | `http://host:8000/apiv2` |
| Адрес запроса | `/tasks/create/file` | `/tasks/create/file/` (со слэшем: без него Django может сделать редирект и потерять тело POST) |
| Заголовок | `Authorization: Bearer …` | `Authorization: Token …` |
| Маршрут сети | не передавался | параметр `route` (по умолчанию `inetsim`) |
| Опции задачи | не было | параметр `options` |
| Пакет анализа | неизвестные типы превращались в `exe` | неизвестные типы отправляются **без** пакета: CAPE определяет тип сам |
| Имя машины | обязательное | необязательное (пусто = любая) |
| Ответ API | смотрелся только HTTP-код | дополнительно разбирается JSON: CAPE может ответить HTTP 200 с `"error": true` |

Исправлено попутно: регулярное выражение для старых `.doc` (`Composite Document File V\d`) было записано с лишним обратным слэшем и никогда не срабатывало; временные файлы теперь создаются в уникальных папках и всегда удаляются.

## Что нужно на стороне CAPE

В `conf/api.conf`:

- `[filecreate] enabled = yes` (по умолчанию включено);
- если используете токен: `token_auth_enabled = yes` в секции `[api]`. Токен создаётся командой  
  `sudo -u cape uv run --no-sync python manage.py drf_create_token <пользователь>` (из каталога `web`)  
  либо запросом `curl -d "username=U&password=P" http://HOST:8000/apiv2/api-token-auth/`;
- следите за лимитами запросов (`ratelimit`, `rps`/`rpm` в секции `[filecreate]`): при большом потоке файлов из Suricata они могут отбрасывать часть отправок.

В `conf/routing.conf` для маршрута `inetsim`:

- `[inetsim] enabled = yes`, а также `server` (адрес INetSim), `interface`, при необходимости `dnsport` и `ports`;
- запущен `cape-rooter` (от root), запущен сам INetSim на указанном адресе.

> **Важно про маршрут по умолчанию.** `enabled = yes` в секции `[inetsim]` лишь *разрешает* такой маршрут, но не делает его основным. Если в запросе `route` не указан, CAPE берёт `[routing] route` (в поставке `none`, то есть у гостя нет сети). Плагин по умолчанию сам передаёт `route=inetsim`, поэтому от общего значения вы не зависите.

## Установка на OPNsense

От root на файрволе.

**1. Зависимости демона**

```sh
pkg update
pkg install -y p5-libwww p5-HTTP-Message p5-XML-XPath p5-File-LibMagic
# для https:// в адресе API:
pkg install -y p5-LWP-Protocol-https
```

(`JSON::PP` и `File::Temp` входят в состав Perl.)

**2. Копирование плагина.** Скопируйте папку на файрвол и запустите установщик:

```sh
scp -r OPNsenseSuricata2Cape root@FIREWALL:/root/
ssh root@FIREWALL
cd /root/OPNsenseSuricata2Cape && sh ./dev-install.sh
```

(Вариант через git: `REPO_URL=https://github.com/ВЫ/РЕПО.git sh ./dev-install.sh`.)

Если плагин уже стоял раньше, его сохранённые настройки не перезаписываются, а **новые поля заполняются значениями по умолчанию**. Адрес API и тип песочницы при этом остаются старыми: поменяйте их вручную (см. ниже).

**3. Настройка в GUI**

1. **Services → Intrusion Detection → Settings**: включить IDS, выбрать интерфейсы, Apply.
2. **Services → Intrusion Detection → Administration → Logging**: включить *eve syslog output* и *eve HTTP logging*, Apply (плагин сам эти два пункта не переключает).
3. **Services → Suricata2Cape**: включить, задать протоколы и расширения, параметры песочницы, нажать Apply.

## Настройки песочницы

| Поле | Значение |
|---|---|
| Sandbox type | `CAPEv2` (по умолчанию) или `Cuckoo 2.x (legacy)` |
| Sandbox API URL | CAPE: `http://ХОСТ:8000/apiv2`. Cuckoo 2.x: `http://ХОСТ:8090` |
| Sandbox API Token | необязательно; для CAPE нужен, только если включён `token_auth_enabled` |
| Sandbox machine (label) | метка ВМ из конфига CAPE (например, из `kvm.conf`); пусто = любая подходящая |
| Analysis network route | `inetsim` (по умолчанию), `internet`, `tor`, `none`, `drop` или имя VPN. Пусто = маршрут по умолчанию из `routing.conf` |
| Extra task options | строка `options` через запятую, например `timeout=120,enforce_timeout=1` |

Для работы с отдельной веткой Cuckoo 2.x выберите *Cuckoo 2.x (legacy)* и укажите адрес `http://ХОСТ:8090`: тогда используются старые адреса запросов и заголовок `Bearer`.

> **Осторожно с `internet`.** Файлы приходят из реального трафика автоматически. Маршрут `internet` выпускает малварь в настоящую сеть, поэтому для автоматического потока я рекомендую `inetsim`.

## Как определяется тип файла

Suricata сохраняет файл под именем-хэшем, расширения у него нет. Демон определяет тип по содержимому (libmagic) и копирует файл во временный файл с подходящим расширением (`sample.exe`, `sample.dll`, `sample.doc`, `sample.pdf` и т. д.) перед отправкой. Для типов, которые он не узнаёт, отправляется `sample.bin` **без** параметра `package`, и CAPE выбирает способ запуска сам. Пакета `php` в CAPE нет, поэтому для PHP-скриптов пакет тоже не передаётся.

## Проверка и логи

Главный журнал: `tail -f /var/log/suricata2cuckoo-events.log`. Нормальные строки:

```
Submitting /var/log/suricata/filestore/ab/… as sample.exe (package=exe, route=inetsim, flavor=cape) to http://…/apiv2/tasks/create/file/
Sandbox API OK for …: {"error": false, "data": {"task_ids": [12]}}
```

Ручная проверка API с файрвола или другой машины:

```sh
curl -H "Authorization: Token ВАШ_ТОКЕН" \
     -F file=@test.exe -F route=inetsim \
     http://ХОСТ:8000/apiv2/tasks/create/file/
```

Сводный отчёт о состоянии: `sh /usr/local/opnsense/scripts/OPNsense/Suricata2Cuckoo/diagnose.sh`.

## Частые проблемы

| Симптом в логе | Причина |
|---|---|
| `404 Not Found` | неверный адрес: для CAPE нужен `…:8000/apiv2`, а не `:8090` |
| `401`/`403` | токен не передан или не включён `token_auth_enabled` в `api.conf` |
| `Sandbox API rejected … ` при HTTP 200 | CAPE принял запрос, но отклонил задачу (в тексте указана причина: отключён API, нет такой ВМ или маршрута, лимит запросов) |
| анализ идёт, но сети у гостя нет | `route` пуст, а в `routing.conf` стоит `none`; либо `inetsim` не настроен или не запущен `cape-rooter` |
| файлы не появляются в папке | не включены *eve syslog* / *eve HTTP* в IDS, не нажат Apply в Suricata2Cape |

## Пути

| Назначение | Путь |
|---|---|
| Правила извлечения | `/usr/local/etc/suricata/rules/file-extract.rules` |
| file-store Suricata | `/var/log/suricata/filestore/` |
| Конфиг демона | `/usr/local/etc/suricata2cuckoo/suricata2cuckoo.conf` |
| Журнал демона | `/var/log/suricata2cuckoo-events.log` |

Зарезервированный диапазон SID: 1000001–1000999.

## Статус проверки

Демон проверен на тестовом сервере, имитирующем API CAPE (адрес со слэшем, заголовок `Token`, поля `package`/`route`/`options`/`machine`, обработка `"error": true`, режим legacy Cuckoo). С настоящим CAPE и на живом OPNsense полный цикл **ещё не прогонялся**, это нужно проверить при первой установке.
