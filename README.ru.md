# Prohod (Проход)

[English](README.md)

**Prohod** («Проход») — программа маршрутизации доменов для OpenWrt. Одна программа на Go с
sing-box внутри (как библиотека) направляет трафик выбранных доменов, подсетей, устройств и
BitTorrent-клиентов через прокси или сетевые интерфейсы, а остальной трафик идёт как обычно через
роутер. Страница LuCI встроена в пакет (меню **Службы → Prohod** / **Services → Prohod**).

> Prohod — независимый форк и ребрендинг. Основа: [podkop-experimental](https://github.com/podkop-net/podkop-experimental)
> (основан на [podkop](https://github.com/itdoginfo/podkop)), протокольные доработки из
> [Forkop / sing-box-forkop](https://github.com/ushan0v/sing-box-forkop) и исходный
> [sing-box](https://github.com/SagerNet/sing-box). Это **не** официальные выпуски указанных проектов.
> Подробнее — в [NOTICE](NOTICE) и [LICENSE](LICENSE).

## Что умеет эта версия (Prohod поверх podkop-experimental 0.8.30)

К базовым возможностям `podkop-experimental` (Go-демон с sing-box внутри, защита DNS при падениях, диагностика блокировок и «лечение» серверов, авто-выбор `fastest`/`loss`/`balance`) добавлено:

- **Подписки**: форматы Clash/mihomo YAML и SIP008 наряду со ссылками/base64/Xray JSON/sing-box JSON; локальные файлы подписок из `/etc/prohod/` и `/etc/subscriptions/` с отслеживанием изменений без разрыва открытых соединений; regex-фильтры и исключение протоколов на источник, переименование/префикс/суффикс и JSON-патч серверов с проверкой через ядро; подписочные ссылки TrustTunnel (`tt://`) и Mieru (`mieru://`, `mierus://`).
- **Правила**: ограничение по портам назначения (`443`, `8000-9000`) с логическим AND к доменам/устройствам и захватом ports-only секций в nftables.
- **DNS**: `udp`/`tcp`/`tls`(DoT)/`https`(DoH) с портами и путями, запросы через выбранную секцию (`dns_detour`), несколько bootstrap-IP, статические хосты, прямой unmatched DNS без петли и отдельные DNS-only правила (`dns_rule`) с собственными резолверами.
- **Туннели внутри ядра**: профили WireGuard и AmneziaWG из `.conf` (включая параметры обфускации AWG 2.0/3.x) как sing-box endpoint'ы, с работой в правилах, группах URLTest и каскадах; внешние netifd-интерфейсы тоже поддерживаются.
- **VPN-сервер на роутере**: VLESS (TLS/Reality/VLESS Encryption/Flow), Trojan, Shadowsocks, Hysteria2, TUIC, VMess, AnyTLS, Mixed/HTTP/SOCKS, TrustTunnel, Mieru — с клиентскими учётками, автогенерацией ключей/сертификатов, маршрутизацией по серверу/клиенту (`auth_user`), открытием портов через fw4 include и выдачей ссылок/JSON из интерфейса. См. [docs/SERVER.ru.md](docs/SERVER.ru.md).
- **Резервное копирование и миграции**: вкладка **Backup** с экспортом UCI, обязательным превью перед импортом, переносом из Prohod/Podkop 0.7/Forkop и автоматическим откатом при неудачном apply.

## Пакеты и протоколы

Prohod собирается в **один пакет ядра `prohod`** для OpenWrt 25.12 (`apk`) плюс пакеты LuCI:

| Пакет | Что входит |
|---|---|
| `prohod` | `/usr/bin/prohod`, init-скрипты, начальный `/etc/config/prohod`, правила fw4/nftables и встроенная панель YACD (`/usr/share/prohod/yacd`) |
| `luci-app-prohod` | Страница LuCI (`view/prohod/...`), пункт меню `admin/services/prohod` и ACL `luci-app-prohod` |
| `luci-i18n-prohod-ru` | Русский перевод страницы (необязательно; английский язык встроен) |

В один пакет `prohod` вкомпилирован полный набор протоколов: VLESS, Trojan, Shadowsocks, Hysteria2,
TUIC, SOCKS и HTTP, а также VMess, ShadowTLS, AnyTLS, Snell, SSH, Tor и Hysteria (1) для ссылок и
Outbound JSON, а также WireGuard и сетевые интерфейсы. Бинарник собирается на чистом Go
(`CGO_ENABLED=0`) без Chromium cronet: **NaiveProxy в текущую сборку не входит**. Tor-выходы по
умолчанию выключены, пока их не разрешить в настройках и не установить пакет `tor`.

Пакет конфликтует с `podkop`, `podkop-exp`, `podkop-engine` и старыми пакетами LuCI, чтобы две
службы не дрались за dnsmasq, nftables и метки маршрутизации. Файл `/etc/config/podkop` Prohod
не удаляет и не перезаписывает.

## Установка

**Требования:** OpenWrt **25.12.x с `apk`** (OpenWrt 23.05/24.10 и `opkg`/`.ipk` отклоняются
сразу, до каких-либо изменений), не менее 80 МБ ОЗУ и достаточно свободного флеша (для Routerich BE7200:
4× Cortex-A53, 1 ГБ RAM, 512 МБ flash — достаточно с большим запасом). Архитектура
пакетов: `. /etc/openwrt_release; echo "$DISTRIB_ARCH" | tr '_' '-'`.

Сборка пакетов и релизов настроена на GitHub Actions для **двух репозиториев** (`prohod` и форк ядра
`prohod-engine`). Полная пошаговая инструкция публикации, тегирования `vX.Y.Z` и установки на
Routerich BE7200 — в **[docs/RELEASE.ru.md](docs/RELEASE.ru.md)**.

### Через скрипт установки

Укажите репозиторий с релизами через переменную `PROHOD_REPO` (или один раз замените заглушку
`lBlickl/prohod` в `install.sh`: `sed -i 's|lBlickl/prohod|yourorg/prohod|g' install.sh`):

```sh
wget -O /tmp/install.sh https://raw.githubusercontent.com/yourorg/prohod/main/install.sh
PROHOD_REPO=yourorg/prohod sh /tmp/install.sh
```

Что делает установщик:

1. Проверяет, что роутер на OpenWrt 25.x с `apk` и база пакетов `apk` читается.
2. Скачивает метаданные релиза и `.apk` строго **по HTTPS** из релизов GitHub репозитория
   `PROHOD_REPO`. Каждый файл проверяется по SHA-256 из `digest` API GitHub или файла `SHA256SUMS`
   релиза. Отсутствие суммы — отказ (кроме явного `--allow-unverified`), **несовпадение суммы —
   всегда отказ**.
3. Показывает список конфликтующих пакетов Podkop (`podkop`, `podkop-exp`, их страницы, переводы и
   движки) и пакетов, перехватывающих DNS (`https-dns-proxy`, `nextdns`, `luci-app-xray`), и спрашивает
   разрешение на удаление (при `-y`/`--yes` отвечает «да» без вопросов). Отказ от удаления ничего
   не меняет на роутере.
4. Перед удалением пакетов сохраняет копию `/etc/config/podkop` и восстановит её, если скрипт
   удаления пакета удалит файл. Сам `/etc/config/podkop` **никогда не удаляется**.
5. Ставит нужные модули ядра (`kmod-nft-tproxy`, `kmod-nf-conntrack-netlink`) из фидов OpenWrt с
   обычной проверкой подписи репозитория, затем ставит проверенные локальные APK-файлы.

   Поскольку собственные релизные APK обычно не подписаны ключом OpenWrt, локальные файлы ставятся
   через `apk add --allow-untrusted` — но **только после обязательной проверки их SHA-256** по HTTPS
   (кроме явного `--allow-unverified` для локальных тестовых сборок). Сначала ставится `prohod`,
   затем отдельным шагом страница и перевод, в конце выполняется `sync`.
6. При свежей установке, если `/etc/config/prohod` ещё нет (или он пуст), а `/etc/config/podkop`
   есть, настройки импортируются один раз **до старта службы** (см. ниже). В системном журнале
   используется тег `prohod`, журнал установки сохраняется в `/tmp/prohod-install.log` до перезагрузки.

После установки или обновления очистите кеш браузера (или откройте LuCI в приватном окне) и откройте
**Services → Prohod**. Установщик также сообщает версию программы и напоминает, что исходный файл
`/etc/config/podkop` остался на месте.

#### Опции установщика

| Опция | Действие |
|---|---|
| `-y`, `--yes` | неинтерактивное согласие на удаление конфликтующих пакетов и установку старого выпуска |
| `--ru` / `--no-ru` | поставить или пропустить `luci-i18n-prohod-ru` |
| `--release X.Y.Z` | поставить конкретный релиз `vX.Y.Z` (строгий формат `x.y.z`) вместо последнего |
| `--from DIR` | ставить локальные `.apk` из каталога `DIR`, а не скачивать с GitHub |
| `--allow-unverified` | явное согласие ставить пакеты без записи о SHA-256 (несовпадение суммы всё равно запрещено) |
| `-h`, `--help` | справка |

### Установка без API GitHub

Если исчерпан лимит API GitHub (60 запросов в час с одного адреса), скачайте файлы на компьютере со
страницы релиза Prohod и скопируйте на роутер:

- `prohod-<версия>-<арх>.apk`, например `prohod-0.1.0-aarch64-cortex-a53.apk` (архитектура роутера
  через дефис; для Routerich BE7200 это `aarch64-cortex-a53`);
- `luci-app-prohod-<версия>.apk`;
- при желании `luci-i18n-prohod-ru-<версия>.apk`;
- файл `SHA256SUMS` (публикуется в релизе и создаётся скриптом `sdk/build.sh`).

Скопируйте их вместе в `/tmp/prohod-pkgs` (`scp -O` для dropbear без SFTP):

```sh
ssh root@192.168.1.1 mkdir -p /tmp/prohod-pkgs
scp -O *.apk SHA256SUMS root@192.168.1.1:/tmp/prohod-pkgs/
```

И запустите установку с `--from`. Если в каталоге есть `SHA256SUMS`, каждый пакет сверяется с ним.
Если вы скопировали только `.apk` без `SHA256SUMS`, добавьте явное `--allow-unverified`, подтверждая,
что доверяете этим локальным файлам:

```sh
sh install.sh --from /tmp/prohod-pkgs --yes --ru
# либо для локальной сборки без SHA256SUMS:
# sh install.sh --from /tmp/prohod-pkgs --yes --allow-unverified
```

Скрипт `sdk/build.sh` собирает только `.apk` в официальных SDK OpenWrt 25.12 и компилирует ядро из
локального checkout **`prohod-engine`** (монтируется в контейнер как `/engine` или путь `ENGINE_SRC`).
Из родительской папки с каталогами `prohod/` и `prohod-engine/` для Routerich BE7200:

```sh
mkdir -p out && chmod 777 out
docker run --rm --user root -e PROHOD_VERSION=0.1.0 \
  -v "$PWD/prohod:/src:ro" -v "$PWD/prohod-engine:/engine:ro" -v "$PWD/out:/out" \
  openwrt/sdk:mediatek-filogic-v25.12.6 sh /src/sdk/build.sh
```

`sdk/gen-matrix.py` по умолчанию ставит первыми архитектуры `aarch64_cortex-a53` (`mediatek/filogic`,
Routerich BE7200) и `x86_64` под OpenWrt **25.12.6**.

## Переезд и откат

### Перенос настроек из Podkop / podkop-exp

У Podkop настройки лежат в `/etc/config/podkop`, у Prohod — в `/etc/config/prohod` (имя пакета UCI
`prohod`, формат `config_version '2'`). Работать одновременно с перехватом одного и того же dnsmasq
и nftables эти службы не должны.

При первой установке пакета (из postinst или `uci-defaults`), если `/etc/config/prohod` ещё нет или
он пуст, а `/etc/config/podkop` существует, Prohod один раз импортирует настройки **до запуска**
службы и пишет сообщение в журнал с тегом `prohod`.

Импорт можно запустить и вручную:

```sh
# По умолчанию из /etc/config/podkop в /etc/config/prohod:
prohod import_podkop

# Явный путь к исходному файлу; --force разрешает перезаписать уже непустой /etc/config/prohod:
prohod import_podkop /путь/к/старому/конфигу --force

# Справка по команде:
prohod import_podkop -h
```

Гарантии `prohod import_podkop [path]`:

- Исходный файл читается на месте и **не изменяется вообще** (ни содержимое, ни права, ни время
  изменения): это и есть полная резервная копия настроек Podkop.
- Конверсия выполняется **в памяти**: формат 0.7 и ранние 0.8 приводятся к формату 2 теми же
  шагами `migrate`, ненужные опции удаляются, `cache_path` из каталогов podkop/sing-box переносится
  на каталоги Prohod (`/usr/share/prohod/cache.db`, `/var/run/prohod/...`) без перемещения и
  удаления старых файлов кеша на диске.
- Результат проверяется читателем модели Prohod (`model`) **до записи** и сохраняется атомарно
  (временный файл рядом + переименование) в `/etc/config/prohod` с правами **`0600`** — пароли и
  ключи прокси защищены от чтения другими пользователями.
- Непустой существующий `/etc/config/prohod` **не перезаписывается** без `--force`. При ошибке —
  сообщение в stderr и код возврата 1; при успехе выводится краткая сводка (число правил, источников
  и строк участников) и решения конверсии.

Кешированные списки подписок Podkop не переносятся: Prohod скачивает их в свой каталог
`/usr/share/prohod/subscriptions` и создаёт свой идентификатор устройства `/etc/prohod/hwid`.

### Откат обратно на Podkop

Поскольку `/etc/config/podkop` при импорте остаётся нетронутым, после удаления Prohod можно снова
поставить исходный Podkop из его репозитория — он увидит свои прежние настройки. Удаление Prohod
без затрагивания `/etc/config/podkop`:

```sh
apk del luci-i18n-prohod-ru luci-app-prohod prohod
```

Если также нужно стереть настройки и кеш самого Prohod (не обязательно для отката):

```sh
rm -f /etc/config/prohod
rm -rf /usr/share/prohod /var/run/prohod
```

Полная инструкция удаления (dnsmasq и модули ядра) — в [руководстве](docs/GUIDE.ru.md#полностью-удалить-prohod).

## Основные пути и идентификаторы

| Объект | Значение |
|---|---|
| Исполняемый файл | `/usr/bin/prohod` |
| Настройки UCI | `/etc/config/prohod` (пакет `prohod`, права `0600`) |
| Init-скрипты | `/etc/init.d/prohod` и `/etc/init.d/prohod-early` |
| Имя службы procd / ubus | `prohod` (методы ubus: `run` только для чтения, `run_write` для пишущих in-process команд) |
| Сокет управления | `/var/run/prohod/ctl.sock` (`0600`, только root) |
| Каталоги данных и состояния | `/var/run/prohod` (оперативная память), `/usr/share/prohod` (флеш), `/etc/prohod/hwid` |
| Таблица nftables | `inet ProhodTable` |
| Таблица маршрутов | строка `105 prohod` в `/etc/iproute2/rt_tables` |
| Правило fw4 и include | `/usr/share/nftables.d/chain-pre/input/30-prohod.nft`, секция `firewall.prohod` |
| LuCI | меню `admin/services/prohod`, представления `view/prohod/...`, ACL `luci-app-prohod`, перевод `prohod` |
| Журнал | `logread -e prohod` или `prohod check_logs` |

Домен самопроверки FakeIP заканчивается на `fakeipchecker.prohod.invalid` (RFC 2606 `.invalid`,
отвечается локально из FakeIP sing-box, наружу запрос не уходит).

## Документация

| | |
|---|---|
| [Руководство пользователя](docs/GUIDE.ru.md) | настройка, вкладки, протоколы, [если что-то не работает](docs/GUIDE.ru.md#если-что-то-не-работает) |
| [Бэкенд (Go)](src/backend/README.md) | структура пакетов, теги сборки, тесты |
| [LICENSE](LICENSE) / [NOTICE](NOTICE) | лицензии и благодарности авторам исходных проектов |

## Лицензии

Код бэкенда и интерфейса — **GPL-2.0-or-later** ([LICENSE](LICENSE)); встроенный sing-box —
**GPL-3.0-or-later** (поэтому итоговый бинарник распространяется на условиях, совместимых с
GPL-3.0). Панель YACD распространяется по лицензии MIT (текст лицензии внутри её каталога).
Проект берёт начало в Podkop / podkop-experimental, а также использует наработки Forkop и
sing-box; упоминание этих проектов носит фактический характер и не означает официальной поддержки.
