# OPNsense Suricata2Cape

Плагин для **OPNsense**: берёт файлы, которые **Suricata** вытащила из трафика (file-store), и автоматически отправляет их на анализ в песочницу **CAPE (CAPEv2)**.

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
| Заголовок | `Authorization: Bearer …` | `Authorization: Token …` (токен служебного пользователя CAPE) |
| Маршрут сети | не передавался | поле `route` (по умолчанию `inetsim`) |
| Опции задачи | не было | поле `options`; `timeout`, `enforce_timeout`, `priority` из него уходят в CAPE отдельными полями задачи |
| Пакет анализа | неизвестные типы превращались в `exe` | неизвестные типы и HTML отправляются **без** пакета: CAPE выбирает сам |
| Имя машины | обязательное | необязательное (пусто = любая) |
| Ответ API | смотрелся только HTTP-код | дополнительно разбирается JSON: CAPE может ответить HTTP 200 с `"error": true` |
| Ошибка отправки | файл терялся | при недоступности CAPE (ошибки 5xx, 408, 429, обрыв связи) демон повторяет отправку: через 30 с, затем с удвоением паузы до 15 мин, около 6 часов |

Исправлено попутно: регулярное выражение для старых `.doc` (`Composite Document File V\d`) никогда не срабатывало; временные файлы создаются в уникальных папках и всегда удаляются; значения настроек экранируются в конфиге демона; конфиг с токеном после Apply доступен только root (0600).

## Схема сети

```
OPNsense ──(HTTP, порт 8000, токен API)──► CAPE web/API 0.0.0.0:8000
Пользователи подсети ──(логин и пароль)──► тот же веб-интерфейс
```

Веб-интерфейс CAPE открыт для подсети, но закрыт паролем, а API закрыт токенами. Пароль нужен для обоих: в CAPE веб-интерфейс и API защищаются отдельно. Если включить только пароль на веб-интерфейс, через API (`/apiv2/…`) без всякого входа по-прежнему можно читать отчёты и скачивать файлы, созданные малварью, и дампы процессов.

| Кто | Как входит |
|---|---|
| Человек в браузере | логин и пароль (`[web_auth]` в `web.conf`) |
| OPNsense | токен служебного пользователя `opnsense` без пароля (`token_auth_enabled` в `api.conf`) |

Соединение идёт по HTTP без шифрования: пароль и токен видны тому, кто перехватывает трафик в этой подсети.

Доступ OPNsense → CAPE:8000 согласуйте с администраторами сети и откройте на маршрутизаторах между ними, если они есть. Гостевая ВМ CAPE до порта 8000 не достаёт, если её трафик к хосту ограничен файрволом (в нашей установке это служба `cape-guard`).

## Установка

### 1. Машина CAPE: пароль и токены

Команды выполняются на машине CAPE (Ubuntu 24.04, CAPE в `/opt/CAPEv2`, утилита `uv`). Конфиги лучше сначала скопировать: `sudo cp -a /opt/CAPEv2/conf /root/cape-conf-backup-$(date +%F)`.

**1. Вход по паролю в веб-интерфейс.** В `/opt/CAPEv2/conf/web.conf`, секция `[web_auth]`:

```ini
[web_auth]
enabled = yes
```

Там же, в секции `[registration]`, выключите подтверждение почты. По умолчанию оно включено (`email_confirmation = yes`), и без настроенной почты CAPE после входа требует подтвердить адрес и дальше не пускает:

```ini
[registration]
enabled = no
email_required = no
email_confirmation = no
```

`enabled = no` означает, что самостоятельная регистрация на сайте выключена: пользователей заводит администратор.

**2. Токены для API.** В `/opt/CAPEv2/conf/api.conf`, секция `[api]`:

```ini
[api]
ratelimit = no
token_auth_enabled = yes
```

`ratelimit = no` обязательно: при включённых токенах CAPE иначе ограничивает каждого пользователя 5 запросами в минуту (`default_user_ratelimit`). Под это ограничение попадут и страницы веб-интерфейса, которые раз в несколько секунд опрашивают API, и поток файлов с OPNsense.

**3. Пользователи.** Из папки веб-интерфейса, от пользователя `cape`:

```bash
cd /opt/CAPEv2/web

# таблицы пользователей в базе веб-интерфейса (после установки CAPE их ещё нет;
# без этого шага: "no such table: auth_user"). Повторный запуск безопасен.
sudo -u cape uv run --no-sync python manage.py migrate

# администратор для входа в браузере (спросит имя, почту и пароль)
sudo -u cape uv run --no-sync python manage.py createsuperuser

# служебный пользователь для OPNsense: без пароля, войти в браузере им нельзя
sudo -u cape uv run --no-sync python manage.py shell -c "from django.contrib.auth.models import User; User.objects.create_user('opnsense')"

# токен для него: команда выводит его на экран, сохраните его для настройки плагина
sudo -u cape uv run --no-sync python manage.py drf_create_token opnsense
```

Новый токен вместо старого: `drf_create_token -r opnsense` (старый сразу перестаёт работать).

**4. Адрес, на котором слушает CAPE.** Стандартная служба `cape-web` слушает `0.0.0.0:8000`, то есть всю сеть (`GRANIAN_HOST=0.0.0.0` в `systemd/cape-web.service`). Поэтому шаги 1–3 нужно сделать в любом случае: без них CAPE открыт для всей сети без пароля.

```bash
ss -lnt | grep ':8000 '
```

Ожидается `0.0.0.0:8000`. Строк может быть несколько, по одной на рабочий процесс (`GRANIAN_WORKERS`, по умолчанию 4): это нормально.

Если там `127.0.0.1:8000`, адрес переопределён в `/opt/CAPEv2/custom/conf/cape-web.env` или `/opt/CAPEv2/conf/cape-web.env`. Уберите из них строку `GRANIAN_HOST=…` (или впишите `GRANIAN_HOST=0.0.0.0`) и выполните `sudo systemctl restart cape-web`.

**5. Проверка.** В браузере на другом компьютере подсети: `http://АДРЕС_CAPE:8000` должен показать страницу входа. Откройте в приватном окне любой отчёт по прямой ссылке `http://АДРЕС_CAPE:8000/analysis/1/`: он тоже должен требовать входа.

С OPNsense (запросы без файла, задача не создаётся):

```sh
# без токена: должен быть отказ
curl -s -m 10 -w '\nHTTP %{http_code}\n' -X POST http://АДРЕС_CAPE:8000/apiv2/tasks/create/file/
# с токеном: должна быть ошибка "No file was submitted"
curl -s -m 10 -w '\nHTTP %{http_code}\n' -X POST -H "Authorization: Token ТОКЕН" http://АДРЕС_CAPE:8000/apiv2/tasks/create/file/
```

| Ответ | Значение |
|---|---|
| без токена: `Authentication credentials were not provided` (или похожий отказ); с токеном: `{"error": true, "error_value": "No file was submitted"}` | всё работает |
| без токена тоже `No file was submitted` | токены не включены: проверьте `api.conf` и перезапустите `cape-web` |
| с токеном отказ `Invalid token` | токен скопирован неверно |
| `HTTP 000` | соединения нет: порт 8000 закрыт на самом OPNsense (нужно разрешающее правило TCP 8000 к адресу CAPE), на маршрутизаторе по пути, или `cape-web` не слушает `0.0.0.0` |

### 2. OPNsense: установка плагина

**Одной командой** (от root в консоли OPNsense, нужен доступ к github.com):

```sh
fetch -o - https://raw.githubusercontent.com/kolixxx/Opnsense-Suricata2Cape-Plugin/v0.2.2/install.sh | sh
```

Команда скачивает установщик выпуска `v0.2.2`, а он устанавливает зависимости Perl через `pkg`, скачивает архив того же выпуска с GitHub и ставит из него файлы плагина (шаги 2а и 2б ниже). Ссылка привязана к выпуску, а не к ветке `main`: изменения в репозитории не попадут на файрвол, пока вы сами не поменяете версию в ссылке. Посмотреть установщик до запуска: `fetch -o - https://raw.githubusercontent.com/kolixxx/Opnsense-Suricata2Cape-Plugin/v0.2.2/install.sh | less`.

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

Если плагин уже стоял раньше, его сохранённые настройки не перезаписываются, новые поля получают значения по умолчанию (см. «Обновление»).

### 3. OPNsense: настройка в GUI

1. **Services → Intrusion Detection → Administration → Settings**: включить IDS, выбрать интерфейсы, Apply.
2. Там же, **Logging**: включить *eve syslog output* и *eve HTTP logging*, Apply (плагин эти два пункта не переключает).
3. **Services → Suricata2Cape**: заполнить поля (таблица ниже), включить плагин, нажать **Apply**.

При Apply плагин пишет `file-extract.rules` и `custom.yaml` Suricata, включает в настройках IDS вывод файлов и file-store, перезапускает Suricata и демон и включает автозапуск демона (`suricata2cuckoo_enable=YES`). Если позже меняете настройки IDS, ещё раз нажмите Apply в Suricata2Cape.

## Настройки песочницы

| Поле | Значение |
|---|---|
| Sandbox API URL | `http://АДРЕС_CAPE:8000/apiv2` |
| Sandbox API Token | токен пользователя `opnsense` из шага 1 (`drf_create_token`) |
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
Submitting /var/log/suricata/filestore/ab/… as sample.exe (package=exe, route=inetsim) to http://…/apiv2/tasks/create/file/
Sandbox API OK for …: {"error": false, "data": {"task_ids": [12], …}}
```

При недоступности CAPE: `Sandbox API failed for …: 500 … (will retry)`, после всех попыток `Giving up on …`.

Состояние службы: `service suricata2cuckoo status`. Ошибки запуска: `/var/log/suricata2cuckoo.log`. Сводный отчёт: `sh /usr/local/opnsense/scripts/OPNsense/Suricata2Cuckoo/diagnose.sh`.

Полный цикл: скачайте через защищаемый интерфейс безвредный файл из списка расширений и смотрите журнал демона, а потом страницу задачи в веб-интерфейсе CAPE.

## Частые проблемы

| Симптом в логе | Причина |
|---|---|
| `401` или `403` | токен не задан, неверен или пересоздан (`drf_create_token -r`) |
| `404 Not Found` | неверный адрес API: нужен `…:8000/apiv2` |
| `500 Can't connect …` (will retry) | CAPE выключен, `cape-web` не запущен или порт 8000 закрыт по пути |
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

## Обновление

Новые версии выходят как выпуски на странице Releases. Чтобы обновить плагин, запустите установщик нужного выпуска (под root на OPNsense):

```sh
fetch -o - https://raw.githubusercontent.com/kolixxx/Opnsense-Suricata2Cape-Plugin/v0.2.2/install.sh | sh
```

Установщик перезаписывает файлы плагина. Ваши настройки в `config.xml` сохраняются, новые поля получают значения по умолчанию. Затем:

1. обновите страницу **Services → Suricata2Cape** в браузере (Ctrl+F5), проверьте поля и нажмите **Apply**: это перезапустит демон с новым кодом;
2. убедитесь, что демон работает: `service suricata2cuckoo status`, журнал `/var/log/suricata2cuckoo-events.log`.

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

Настройки плагина и строка `file-extract.rules` в списке правил IDS остаются в `config.xml`. На CAPE удалите служебного пользователя и его токен: `cd /opt/CAPEv2/web && sudo -u cape uv run --no-sync python manage.py shell -c "from django.contrib.auth.models import User; User.objects.filter(username='opnsense').delete()"`.

## Статус проверки

Демон проверен на тестовом сервере, имитирующем API CAPE: адрес со слэшем, заголовок `Token`, поля `package`/`route`/`options`/`timeout`/`enforce_timeout`, отправка HTML без пакета, повтор после ошибки 500. С настоящим CAPE и на живом OPNsense полный цикл **ещё не прогонялся**.
