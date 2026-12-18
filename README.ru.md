# OPNsense Suricata2Cape

Плагин для **OPNsense**: берёт файлы, которые **Suricata** вытащила из трафика (file-store), и автоматически отправляет их на анализ в песочницу **CAPE (CAPEv2)**. Старая Cuckoo 2.x тоже поддерживается, это выбирается настройкой.

Это переработка плагина Suricata2Cuckoo. **Внутренние имена остались прежними** (`suricata2cuckoo`: пути, служба, имена настроек в `config.xml`), чтобы не ломать уже установленные копии. Новое только в видимых названиях (меню, документация) и в поведении, описанном ниже.

English version: [README.md](README.md).

## Как это работает

1. Плагин строит правила Suricata `file-extract.rules` по выбранным протоколам и расширениям и подключает их к IDS.
2. Suricata сохраняет файлы в `file-store` (имена там хэши, без расширения).
3. Демон `suricata2cuckoo.pl` следит за этой папкой и каждый новый файл отправляет в API CAPE (`POST /apiv2/tasks/create/file/`).
4. CAPE анализирует файл в гостевой ВМ с заданным маршрутом сети (по умолчанию `inetsim`, то есть без настоящего интернета).

## Что изменилось по сравнению с Suricata2Cuckoo

| Тема | Было (Cuckoo 2.x) | Стало (CAPE) |
|---|---|---|
| Адрес API | `http://host:8090` | `http://host:ПОРТ/apiv2` |
| Адрес запроса | `/tasks/create/file` | `/tasks/create/file/` (со слэшем: без него Django делает редирект и теряет тело POST) |
| Заголовок | `Authorization: Bearer …` | `Authorization: Token …` (только если в CAPE включены токены) |
| Маршрут сети | не передавался | поле `route` (по умолчанию `inetsim`) |
| Опции задачи | не было | поле `options`; `timeout`, `enforce_timeout`, `priority` из него уходят в CAPE отдельными полями задачи |
| Пакет анализа | неизвестные типы превращались в `exe` | неизвестные типы и HTML отправляются **без** пакета: CAPE выбирает сам |
| Имя машины | обязательное | необязательное (пусто = любая) |
| Ответ API | смотрелся только HTTP-код | дополнительно разбирается JSON: CAPE может ответить HTTP 200 с `"error": true` |
| Ошибка отправки | файл терялся | при недоступности CAPE (ошибки 5xx, 408, 429, обрыв связи) демон повторяет отправку: через 30 с, затем с удвоением паузы до 15 мин, около 6 часов |

Исправлено попутно: регулярное выражение для старых `.doc` (`Composite Document File V\d`) никогда не срабатывало; временные файлы создаются в уникальных папках и всегда удаляются; значения настроек экранируются в конфиге демона; конфиг с токеном после Apply доступен только root (0600).

## Схема сети

```
OPNsense ──(TCP, порт 8001)──► машина CAPE: nginx :8001 ──► CAPE web/API 127.0.0.1:8000
```

Веб-интерфейс CAPE слушает только `127.0.0.1:8000` и наружу не открывается. С сети доступен один nginx на порту 8001, который:

- пропускает только `POST /apiv2/tasks/create/file/` (и `/tasks/create/url/` для CapeMX);
- пускает только адреса из списка (адрес OPNsense, с которого он ходит к CAPE);
- на всё остальное отвечает 403.

Поэтому токен API в CAPE включать не нужно. Включение `token_auth_enabled` в CAPE заодно включает ограничение 5 запросов в минуту (`default_user_ratelimit`) и требует входа для страниц веб-интерфейса, которые обращаются к API.

Доступ OPNsense → CAPE:8001 согласуйте с администраторами сети и откройте на маршрутизаторах между ними, если они есть.

## Установка

### 1. Машина CAPE: открыть приём задач для OPNsense

Команды выполняются на машине CAPE (Ubuntu 24.04).

Узнайте, с какого адреса OPNsense ходит к CAPE. На OPNsense:

```sh
route -n get АДРЕС_CAPE | grep interface     # интерфейс, например em2
ifconfig em2 | grep 'inet '                   # его адрес, например 10.200.1.1
```

Если между ними есть NAT, CAPE увидит другой адрес; это видно в проверке ниже.

**Установите nginx.** На время установки служба маскируется: стандартный сайт nginx слушает порт 80, который на машине CAPE уже занят INetSim, и без маскировки установка завершится ошибкой запуска.

```bash
sudo systemctl mask nginx
sudo apt update
sudo apt install -y nginx
sudo rm -f /etc/nginx/sites-enabled/default
```

Если `apt` всё же сообщил, что не смог запустить nginx, это не страшно: продолжайте, после удаления стандартного сайта он запустится.

**Создайте сайт** `/etc/nginx/sites-available/cape-api`, например `sudo nano /etc/nginx/sites-available/cape-api`. В строке `allow` укажите адрес OPNsense:

```nginx
# Только приём задач CAPE и только для перечисленных адресов.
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

**Включите сайт и запустите nginx:**

```bash
sudo ln -s /etc/nginx/sites-available/cape-api /etc/nginx/sites-enabled/cape-api
sudo nginx -t
sudo systemctl unmask nginx
sudo systemctl enable --now nginx
ss -lnt | grep -E ':8000 |:8001 '
```

Ожидается `127.0.0.1:8000` (CAPE) и `0.0.0.0:8001` (nginx). Гостевая ВМ до порта 8001 не достаёт, если её трафик к хосту ограничен файрволом (в нашей установке это служба `cape-guard`).

**Проверка с OPNsense** (запрос без файла, задача не создаётся):

```sh
curl -s -m 10 -X POST http://АДРЕС_CAPE:8001/apiv2/tasks/create/file/; echo
```

| Ответ | Значение |
|---|---|
| `{"error": true, "error_value": "No file was submitted"}` | всё работает |
| страница `403 Forbidden` | адрес не в списке `allow`. Настоящий адрес клиента: `sudo tail -3 /var/log/nginx/cape-api.error.log` на CAPE; впишите его и выполните `sudo systemctl reload nginx` |
| пусто, таймаут | порт 8001 закрыт где-то по пути (маршрутизатор, файрвол) |

### 2. OPNsense: установка плагина

**Одной командой** (от root в консоли OPNsense, нужен доступ к github.com):

```sh
fetch -o - https://raw.githubusercontent.com/kolixxx/Opnsense-Suricata2Cape-Plugin/v0.2.0/install.sh | sh
```

Команда скачивает установщик выпуска `v0.2.0`, а он устанавливает зависимости Perl через `pkg`, скачивает архив того же выпуска с GitHub и ставит из него файлы плагина (шаги 2а и 2б ниже). Ссылка привязана к выпуску, а не к ветке `main`: изменения в репозитории не попадут на файрвол, пока вы сами не поменяете версию в ссылке. Посмотреть установщик до запуска: `fetch -o - https://raw.githubusercontent.com/kolixxx/Opnsense-Suricata2Cape-Plugin/v0.2.0/install.sh | less`.

**Вручную** то же самое делают шаги 2а и 2б.

#### 2а. Вручную: зависимости демона

От root на OPNsense:

```sh
pkg update
pkg install -y p5-libwww p5-HTTP-Message p5-XML-XPath p5-File-LibMagic
```

`p5-LWP-Protocol-https` нужен, только если адрес API начинается с `https://`. `JSON::PP` и `File::Temp` входят в состав Perl. Если какого-то пакета нет в репозитории OPNsense (`pkg search p5-File-LibMagic`), без `File::LibMagic` демон тоже работает: тип файла он тогда не определяет, и CAPE выбирает способ запуска сам.

Проверка:

```sh
perl -MLWP::UserAgent -MHTTP::Request::Common -MXML::XPath -MJSON::PP -e 'print "ok\n"'
```

#### 2б. Вручную: файлы плагина

Скачайте архив выпуска со страницы Releases репозитория или скопируйте папку `OPNsenseSuricata2Cape` в `/root/` на OPNsense (например, `scp -r OPNsenseSuricata2Cape root@OPNSENSE:/root/`; на OPNsense должен быть включён SSH, **System → Settings → Administration → Secure Shell**). Файлы должны сохранить переводы строк LF: не открывайте и не сохраняйте их в Блокноте Windows.

Затем от root:

```sh
cd /root/OPNsenseSuricata2Cape

# 1) файлы GUI, модели, шаблона, configd и демона
cp -a src/opnsense/* /usr/local/opnsense/
cp -a src/etc/* /usr/local/etc/

# 2) права на запуск
chmod 0755 /usr/local/etc/rc.d/suricata2cuckoo \
           /usr/local/etc/suricata2cuckoo/suricata2cuckoo.pl \
           /usr/local/opnsense/scripts/OPNsense/Suricata2Cuckoo/apply.php \
           /usr/local/opnsense/scripts/OPNsense/Suricata2Cuckoo/ensure_config_defaults.php \
           /usr/local/opnsense/scripts/OPNsense/Suricata2Cuckoo/diagnose.sh

# 3) configd подхватывает новые действия, меню и GUI перечитываются
service configd restart
rm -f /tmp/opnsense_menu_cache.xml /usr/local/opnsense/mvc/app/cache/*.php

# 4) значения по умолчанию в config.xml и первый конфиг демона
/usr/local/opnsense/scripts/OPNsense/Suricata2Cuckoo/ensure_config_defaults.php
configctl template reload OPNsense/Suricata2Cuckoo
ls -l /usr/local/etc/suricata2cuckoo/suricata2cuckoo.conf
```

То же самое делает `sh dev-install.sh` из этой папки (вариант через git: `REPO_URL=https://github.com/kolixxx/Opnsense-Suricata2Cape-Plugin.git sh ./dev-install.sh`).

Если плагин уже стоял раньше, его сохранённые настройки не перезаписываются, новые поля получают значения по умолчанию. Адрес API и тип песочницы при этом остаются старыми: поменяйте их в GUI.

### 3. OPNsense: настройка в GUI

1. **Services → Intrusion Detection → Administration → Settings**: включить IDS, выбрать интерфейсы, Apply.
2. Там же, **Logging**: включить *eve syslog output* и *eve HTTP logging*, Apply (плагин эти два пункта не переключает).
3. **Services → Suricata2Cape**: заполнить поля (таблица ниже), включить плагин, нажать **Apply**.

При Apply плагин пишет `file-extract.rules` и `custom.yaml` Suricata, включает в настройках IDS вывод файлов и file-store, перезапускает Suricata и демон и включает автозапуск демона (`suricata2cuckoo_enable=YES`). Если позже меняете настройки IDS, ещё раз нажмите Apply в Suricata2Cape.

## Настройки песочницы

| Поле | Значение |
|---|---|
| Sandbox type | `CAPEv2` (по умолчанию) или `Cuckoo 2.x (legacy)` |
| Sandbox API URL | `http://АДРЕС_CAPE:8001/apiv2` (через nginx, см. выше). Для Cuckoo 2.x: `http://ХОСТ:8090` |
| Sandbox API Token | пусто. Нужен, только если в CAPE включён `token_auth_enabled` |
| Sandbox machine (label) | метка ВМ из конфига CAPE (`kvm.conf`), например `win10`; пусто = любая подходящая |
| Analysis network route | `inetsim` (по умолчанию). Пусто = маршрут по умолчанию из `routing.conf` CAPE |
| Extra task options | через запятую, например `timeout=120,enforce_timeout=1`. `timeout`, `enforce_timeout`, `priority` уходят отдельными полями задачи, остальное в `options` как есть |

> **Не используйте маршрут `internet`.** Файлы приходят из реального трафика автоматически, и этот маршрут выпустит малварь в настоящую сеть.

## Что выбирать в протоколах и расширениях

CAPE анализирует один файл за раз, примерно 5 минут на файл, то есть около 12 файлов в час. Начните с одного интерфейса, протокола `http` и узкого списка расширений.

Гостевая Windows должна уметь открыть файл. Без Microsoft Office документы `doc`/`docx`/`xls`, а без программы просмотра PDF файлы `pdf` анализироваться не будут: пакет запустится, но открыть файл будет нечем. Если в госте только Windows, разумный список: `exe,dll,msi,zip`.

Следите за местом на машине CAPE: при нехватке (параметр `freespace` в `cuckoo.conf` CAPE) она перестаёт запускать анализы.

## Как определяется тип файла

Suricata сохраняет файл под именем-хэшем, расширения у него нет. Демон определяет тип по содержимому (libmagic) и копирует файл во временный с подходящим расширением (`sample.exe`, `sample.dll`, `sample.doc`, `sample.pdf` и т. д.). Для HTML, PHP и неизвестных типов пакет **не** передаётся, и CAPE выбирает способ запуска сам.

## Проверка и логи

Журнал демона: `tail -f /var/log/suricata2cuckoo-events.log`. Нормальные строки:

```
Submitting /var/log/suricata/filestore/ab/… as sample.exe (package=exe, route=inetsim, flavor=cape) to http://…/apiv2/tasks/create/file/
Sandbox API OK for …: {"error": false, "data": {"task_ids": [12], …}}
```

При недоступности CAPE: `Sandbox API failed for …: 500 … (will retry)`, после всех попыток `Giving up on …`.

Состояние службы: `service suricata2cuckoo status`. Ошибки запуска: `/var/log/suricata2cuckoo.log`. Сводный отчёт: `sh /usr/local/opnsense/scripts/OPNsense/Suricata2Cuckoo/diagnose.sh`.

Полный цикл: скачайте через защищаемый интерфейс безвредный файл из списка расширений и смотрите журнал демона, а потом страницу задачи в веб-интерфейсе CAPE.

## Частые проблемы

| Симптом в логе | Причина |
|---|---|
| `403 Forbidden` | адрес OPNsense не в `allow` в nginx на CAPE |
| `404 Not Found` | неверный адрес API: нужен `…:8001/apiv2` |
| `500 Can't connect …` (will retry) | CAPE выключен, nginx не запущен или порт 8001 закрыт по пути |
| `401` | в CAPE включены токены, а токен не задан или неверен |
| `Sandbox API rejected …` при HTTP 200 | CAPE принял запрос, но отклонил задачу (причина в тексте: нет такой ВМ, маршрута и т. п.) |
| анализ идёт, но у гостя нет сети | маршрут пуст, а в `routing.conf` CAPE стоит `none`; либо не запущены INetSim или `cape-rooter` |
| файлы не появляются в file-store | не включены *eve syslog* / *eve HTTP*, не нажат Apply в Suricata2Cape, трафик не проходит через выбранный интерфейс |

## Пути

| Назначение | Путь |
|---|---|
| Правила извлечения | `/usr/local/etc/suricata/rules/file-extract.rules` |
| Дополнение конфига Suricata | `/usr/local/etc/suricata/custom.yaml` |
| file-store Suricata | `/var/log/suricata/filestore/` |
| Конфиг демона | `/usr/local/etc/suricata2cuckoo/suricata2cuckoo.conf` |
| Журнал демона | `/var/log/suricata2cuckoo-events.log` |

Зарезервированный диапазон SID: 1000001–1000999.

## Удаление

На OPNsense: снимите галочку в **Services → Suricata2Cape**, нажмите Apply (служба остановится, автозапуск выключится). Затем от root:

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

Настройки плагина и строка `file-extract.rules` в списке правил IDS остаются в `config.xml`. На CAPE: `sudo rm /etc/nginx/sites-enabled/cape-api && sudo systemctl reload nginx`.

## Статус проверки

Демон проверен на тестовом сервере, имитирующем API CAPE: адрес со слэшем, заголовок `Token`, поля `package`/`route`/`options`/`timeout`/`enforce_timeout`, отправка HTML без пакета, повтор после ошибки 500. С настоящим CAPE и на живом OPNsense полный цикл **ещё не прогонялся**.
