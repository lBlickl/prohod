# Сборка, публикация на GitHub и релизы Prohod

Prohod состоит из **двух git-репозиториев**, которые публикуются отдельно:

1. **`prohod`** — приложение (Go-демон, встроенный sing-box как модуль, LuCI-страница, пакеты OpenWrt и установщик).
2. **`prohod-engine`** — ядро на базе `podkop-net/sing-box` (`podkop-engine-1.14`, база `e01bbc4d12e0` / `podkop-engine r36`) с перенесёнными протоколами (`prohod_servers`, WireGuard/AmneziaWG endpoint'ы, TrustTunnel, Mieru, серверный VLESS Encryption).

Оба репозитория уже подготовлены локально с сохранённой upstream-историей (`remote upstream`):

- `H:\Проекты\ForkPodkop\prohod` — ветка `main`;
- `H:\Проекты\ForkPodkop\prohod-engine` — ветка `main`.

Оба репозитория открыты по GPL: исходный код и лицензии приложены (`LICENSE`, `NOTICE`, `internal/wireguardgo/LICENSE`).

## 1. Настроить имя владельца GitHub

По умолчанию CI ищет ядро в репозитории **с тем же владельцем**, называющемся `prohod-engine`. Если хотите другое имя репозитория ядра, задайте переменную репозитория `PROHOD_ENGINE_REPO` вида `owner/custom-engine` (Settings → Secrets and variables → Actions → Variables). Для приватного репозитория ядра задайте секрет `PROHOD_ENGINE_TOKEN` (PAT с правом чтения репозитория ядра); по умолчанию используется встроенный `GITHUB_TOKEN` (репозитории должны быть публичными, иначе джобы checkout ядра не получат доступ).

Перед первым пушем из корня папки `prohod` выполните:

```sh
sh sdk/set-github-owner.sh <ваш-github-owner> prohod
cd fe-app-prohod
# Пересобрать main.js, чтобы проверка обновлений и ссылки на документацию указывали на ваш репозиторий:
./node_modules/.bin/tsup            # либо yarn build на Linux
cd ..
git add -A
git commit -m "Configure GitHub owner and repo URLs for releases"
```

Скрипт `set-github-owner.sh` заменяет строки `OWNER/prohod` в URL, тестах и документации, но сохраняет защитную константу `PLACEHOLDER_REPO='OWNER/prohod'` в `install.sh` — случайная сборка без настройки всё ещё будет остановлена установщиком с понятной ошибкой.

## 2. Создать пустые репозитории на GitHub и запушить

На GitHub создайте **два пустых репозитория без автоматического README/лицензии**: `prohod` и `prohod-engine`. Затем (замените `OWNER`):

```sh
# 1. Ядро (пушить первым — CI приложения берёт его при checkout)
cd /h/Проекты/ForkPodkop/prohod-engine
git remote add origin https://github.com/lBlickl/prohod-engine.git
git push -u origin main

# 2. Приложение
cd /h/Проекты/ForkPodkop/prohod
git remote add origin https://github.com/lBlickl/prohod.git
git push -u origin main
```

Первый пуш `main` запускает:

- **Backend tests**: `gofmt` (проверяются только Go-файлы, изменённые поверх базы `podkop-engine` в CI ядра, и всё дерево backend приложения), чистота `go mod tidy`, `go vet` для amd64 и кросс-проверка `linux/arm64`, полный прогон unit-тестов с каноническими тегами, `-race` по пакетам с горутинами, а также kernel netns-тесты `firewall`/`netcfg`/`diag`/`engine/bittorrent` и тесты init-скриптов в закреплённом контейнере Alpine 3.24 (`nftables 1.1.6`).
- **Frontend CI**: установка зависимостей Node 22, Prettier, ESLint (`--max-warnings=0`), полный Vitest и проверка, что закоммиченный `view/prohod/main.js` побайтово совпадает со сборкой.
- **ShellCheck**: все shell-скрипты и скрипты Makefile с baseline проверкой в обе стороны.

## 3. Выпуск релиза `.apk` по тегу

Перед тегированием релиза рекомендуется закрепить версию ядра переменной репозитория `PROHOD_ENGINE_REF` (тег или полный SHA коммита в `prohod-engine`). Сборочный job `preparation` всё равно переводит выбранную ref в точный **полный SHA коммита**, который передаётся во все матричные джобы ядра и приложения.

Выпуск:

```sh
cd /h/Проекты/ForkPodkop/prohod
git tag v0.1.0
git push origin v0.1.0
```

Workflow **Build OpenWrt 25.12 APK and release** выполняет строго последовательные условия:

1. `version` берётся из тега (`v0.1.0` → `0.1.0`, проверка `x.y.z`).
2. Сборка `.apk` начинается **только после прохождения** Backend tests и Frontend CI (`needs` gates).
3. Собирается SDK OpenWrt **25.12.6** в формате **`apk`** (OpenWrt 24.10/`ipk` не собирается):
   - `aarch64_cortex-a53` на таргете **`mediatek/filogic`** — для **Routerich BE7200** (MediaTek MT7987A, 1 ГБ RAM, 512 МБ flash);
   - `x86_64` на таргете `x86/64` — для runtime-проверок CI.
4. Каждый пакет `prohod` проверяется на наличие всех канонических build-тегов в метаданных бинарника (`podkop_full`, `prohod_servers`, `with_trusttunnel`, `with_mieru`, `with_wireguard`) и наличие `/usr/bin/prohod` внутри APK.
5. **Runtime smoke на реальном OpenWrt 25.12.6** (`openwrt/rootfs:x86-64-25.12.6`, Docker на runner):
   - проверка JSON ACL и меню, установка локальных APK через `apk` (SHA256 сверяется до запуска), права `0600` на `/etc/config/prohod`;
   - наличие всех LuCI-модулей (`prohod.js`, `tunnels.js`, `dnsrules.js`, `servers.js`, `backup.js` и `main.js`);
   - `prohod migrate`, `prohod export_config`, превью импорта **без записи файла**, отказ импорта с невалидными портами без изменения файла, импорт `--apply --no-reload` с созданием бэкапа;
   - старт через `/etc/init.d/prohod start`, ожидание регистрации объекта `ubus prohod`, проверка таблицы `nft inet ProhodTable` и вызов `ubus call prohod run` (`get_status`);
   - живой импорт `import_config --apply` через сокет демона (`"applied":true`) и остановка службы.
6. Только после зелёного runtime-теста создаётся GitHub Release с файлами:
   - `prohod-0.1.0-aarch64-cortex-a53.apk` (для BE7200), `prohod-0.1.0-x86-64.apk`;
   - `luci-app-prohod-0.1.0.apk`, `luci-i18n-prohod-ru-0.1.0.apk`;
   - общим `SHA256SUMS` и готовым **`install.sh`**, в котором репозиторий по умолчанию уже подставлен под владельца/репозиторий тега.

Без пуша тега можно запустить ручную сборку через **Actions → Build OpenWrt 25.12 APK and release → Run workflow** (inputs `version`, `openwrt_release`, `only`, `engine_ref`) — релиз при этом не создаётся, APK доступны как artifacts.

### Версия OpenWrt и совместимость модулей ядра

Пакеты зависят от `kmod-nft-tproxy`, `kmod-nft-fib`, `kmod-nf-conntrack-netlink`. В OpenWrt модули ядра привязаны к точной сборке ядра:

- Собирайте под **ту же версию**, что стоит на роутере: посмотрите `DISTRIB_RELEASE` в `cat /etc/openwrt_release` на роутере (например `25.12.5` или `25.12.6`) и передайте её в поле `openwrt_release` при ручном запуске workflow или переключите значение по умолчанию перед тегом.
- На **ванильной OpenWrt 25.12.x** официальный SDK подходит напрямую. На фирменной прошивке Routerich OS со своей сборкой ядра официальные `kmod` могут не совпасть по ABI — для неё нужна сборка в SDK именно этой прошивки (само приложение на чистом Go без cgo собирается под любую такую цель).

## 4. Установка на Routerich BE7200

На роутере с ванильной OpenWrt 25.12 (`apk`) — самый простой путь с готовым релизным `install.sh`:

```sh
wget -O /tmp/install.sh https://github.com/lBlickl/prohod/releases/download/v0.1.0/install.sh
sh /tmp/install.sh --ru
```

Для автоматической установки без вопросов добавьте `-y` (`sh /tmp/install.sh -y --ru`). Либо скачайте `.apk` на компьютер, скопируйте их вместе с `SHA256SUMS` и `install.sh` в `/tmp/pkgs` роутера и выполните проверенную локальную установку:

```sh
sh /tmp/pkgs/install.sh --from /tmp/pkgs --ru
```

При этом `install.sh` сверяет SHA-256 каждого `.apk` по `SHA256SUMS` (несовпадение — отказ даже с `--allow-unverified`), конфликтные старые пакеты Podkop/`podkop-exp` удаляет только после подтверждения или `-y`, **не удаляет** старый `/etc/config/podkop`, а при свежей установке переносит его настройки в `/etc/config/prohod`.

## 5. Импорт настроек после установки

В LuCI (**Службы → Prohod → Backup**) доступны:

- скачивание текущего `/etc/config/prohod` в файл (с предупреждением о секретах);
- вставка или загрузка файла настроек Prohod, Podkop 0.7 или Forkop 2.0 с обязательным **Check preview** (проверка в памяти без записи) и кнопкой **Import and apply** только для проверенного содержимого;
- одна кнопка миграции из существующего на роутере `/etc/config/podkop` (оригинал остаётся нетронутым).

При записи перед изменением сохраняется копия прежних настроек в `/etc/prohod/backups/` с правами `0600`, а запись идёт под блокировкой `uci.Edit`. Применение выполняется синхронно через API работающего демона; если демон отверг конфигурацию или apply завершился ошибкой, прежние настройки автоматически возвращаются в файл и повторно применяются. Восстановить ранее скачанный файл можно тем же окном импорта.

Конвертер Forkop переносит секции маршрутизации (`connection`/`proxy`/`vpn`, `bypass`/`direct`, `block`, `dns`), домены/подсети, порты, `only_devices`, `fully_routed_ips`, `.srs`/`.json` правила, ссылки, подписки с базовыми фильтрами/заголовками/override и сетевые интерфейсы. Ограничения показаны в окне превью заранее, а не прячутся: чужие community-списки Forkop (`forkop-lists`) не совпадают с наборами `allow-domains`, сложные уровни `fallback_group`, per-device `dns_rule` и серверные секции Forkop при необходимости настраиваются вручную после переноса клиентской маршрутизации.
