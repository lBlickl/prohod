# Встроенный VPN-сервер Prohod

Prohod может принимать входящие клиентские подключения сам (через тот же sing-box внутри процесса), одновременно с маршрутизацией исходящего трафика LAN. Серверные секции не смешиваются с секциями правил маршрутизации.

## Типы секций UCI (`/etc/config/prohod`)

- `config server '<имя>'` — VPN-сервер (inbound). Имя секции: `1..64` символов `A-Za-z0-9_`. Тег inbound в sing-box всегда `prohod-srv-<имя секции>` (не зависит от `label`, поэтому одинаковые подписи не конфликтуют).
- `config server_client '<имя>'` — клиентская учётная запись; обязательна ссылка `option server '<имя server-секции>'`.

### Основные опции `server`

| Опция | По умолчанию | Смысл |
| --- | --- | --- |
| `label` | имя секции | Отображаемое имя и основа имени в `#`-фрагменте ссылок |
| `enabled` | `0` | Пока сервер выключен, inbound не создаётся и порт в файрволе не открывается; черновик можно сохранять без порта и клиентов |
| `protocol` | `vless` | `vless`, `trojan`, `shadowsocks`, `hysteria2`, `tuic`, `vmess`, `anytls`, `mixed`, `http`, `socks`, `trusttunnel`, `mieru` |
| `listen` | `0.0.0.0` | IP адреса прослушивания (`::` для IPv6/двойного стека на ядрах с IPv6) |
| `listen_port` | — | Обязателен (1..65535) для включённого сервера; запрещены порты Prohod (53, 9090, 1602–1608), порты настроенных `mixed_proxy_port` и одинаковый числовой порт у двух включённых серверов |
| `open_firewall` | `1` | Открывать порты через include `31-prohod-servers.nft` в chain `input` fw4 (см. ниже) |
| `listen_interfaces` | пусто (все) | Список имён интерфейсов/устройств (`1..15` символов `A-Za-z0-9_.:@-`), с которых разрешён порт; пусто — со всех интерфейсов |
| `public_address` | — | Внешний домен или IP, к которому подключаются клиенты (не `0.0.0.0` и не `::`). Обязателен для ссылок; на время можно передать переопределение в команду/окно ссылок |
| `security` | `reality` для `vless`, `tls` для `trojan`/`hysteria2`/`tuic`/`anytls`/`trusttunnel`, иначе `none` | Доступно: `vless` — `none`/`tls`/`reality`; `trojan` — `none`/`tls`/`reality`; `vmess` — `none`/`tls`; `hysteria2`, `tuic`, `anytls`, `trusttunnel` — только `tls`; `shadowsocks`, `mieru`, `mixed`, `http`, `socks` — только `none` |
| `allow_anonymous` | `0` | Только для `mixed`/`http`/`socks` и только если нет включённых клиентов. Создаёт открытый прокси — на WAN это риск злоупотреблений |
| `routing_mode` | `rules` | `rules`, `direct` или `section` (см. маршрутизацию ниже) |
| `routing_section` | пусто | Для `section` — секция правила `config section` с включённым исходящим селектором; для `rules` — необязательный запасной выход для несовпавшего трафика (пусто — `direct-out`) |

### TLS и Reality

- `tls_server_name` — SNI/CN сертификата. Для `tls` по умолчанию домен `public_address` или `prohod.local`; для `reality` SNI совпадает с `reality_handshake_server`.
- `tls_certificate_path` и `tls_key_path` — только вместе, чистые абсолютные пути (например сертификат `acme.sh`). Если оба пустые, на `Save & Apply` генерируется самоподписанный сертификат ECDSA P-256 (CA=false, ServerAuth, SAN по SNI и IP `public_address`), хранящийся в `/etc/prohod/certs/<секция>/cert.pem` (`0644`) и `key.pem` (`0600`, каталог `0700`). Существующая пара не перегенерируется. Самоподписанные ссылки TLS получают `insecure=1` (или `insecure` в JSON / skipVerification в `tt://`) — для публичных сертификатов проверка включается обычной цепочкой доверия.
- Reality: `reality_handshake_server` (`www.microsoft.com`), `reality_handshake_port` (`443`), `reality_private_key`, `reality_public_key` (вычисляется из приватного), `reality_short_id` (4 случайных байта hex). Приватный ключ X25519 не ротируется, пока задан. В клиентских ссылках Reality добавляется `fp=chrome`.

### VLESS flow и VLESS Encryption

- `flow`: пусто или `xtls-rprx-vision`. Vision требует `security` `tls`/`reality` либо включённый `vless_encryption` (иначе проверка модели отклонит).
- `vless_encryption`: `none` (по умолчанию), `native`, `xorpub`, `random` (только `vless`). Бэкенд хранит серверную строку `vless_decryption` (`mlkem768x25519plus.<mode>.600s.<base64url X25519 private>`) и публичный ключ `vless_encryption_public_key`. Ключи X25519 32-байтные, совместимые с Xray (`encryption.NewServer`/`NewClient` движка). Ссылка клиента получает `encryption=mlkem768x25519plus.<mode>.0rtt.<public>`.

### Параметры протоколов

- `shadowsocks`: `method` — `aes-128-gcm` (по умолчанию), `aes-256-gcm` или `chacha20-ietf-poly1305` (AEAD с произвольным паролем каждого пользователя; 2022 PSK-методы не используются). Inbound слушает TCP и UDP.
- `trusttunnel`: `network` — `tcp` (HTTP/2, по умолчанию), `udp` (HTTP/3 QUIC) или `tcp_udp` (оба listener'а). Inbound TLS обязателен. Ссылка `tt://` использует HTTP/2 для `tcp`/`tcp_udp` и HTTP/3 для `udp`.
- `mieru`: `transport` — `TCP` (по умолчанию) или `UDP`; опционально `mtu` (`576..65535`) и `traffic_pattern` (base64). TLS у mieru нет (собственное шифрование).

### Опции `server_client`

- `server` — имя родительской `server`-секции (обязательно). «Сиротские» строки с несуществующим родителем не удаляются и не роняют `Load`: попадают в `Config.OrphanServerClients` и игнорируются планировщиком с предупреждением.
- `enabled` — `1` по умолчанию.
- `name` — логин для `mixed`/`http`/`socks`/`trusttunnel`/`mieru` (`^[A-Za-z0-9_.@-]{1,64}$`, по умолчанию имя секции) и отображаемое имя для остальных протоколов. Имя аккаунта в inbound (`Username`) берётся из безопасной формы; логины включённых клиентов одного сервера уникальны.
- `uuid` — UUIDv4 для `vless`/`vmess`/`tuic` (генерируется при пустом поле).
- `password` — пароль для всех протоколов кроме `vless`/`vmess` (генерируется 18 случайных байт в base64url при пустом поле).
- `flow` — переопределение VLESS flow клиента (`''` — наследовать сервер).
- `routing_mode` — `''` (наследовать сервер), `direct` или `section`; `routing_section` — имя правила при `section`.

## Генерация ключей и запись через один UCI-двер

Перед чтением модели и построением плана `supervisor.prepare` вызывает `model.EnsureServerSecrets(SettingsPath, "")`:

1. Недостающие самоподписанные сертификаты записываются атомарно (`uci.WriteAtomic`, временный файл + rename).
2. Проверка на копии `uci.Package` считает `applyServerDefaults`: если нечего менять, `uci.Edit` вообще не вызывается (повторный проход — 0 изменений, файл не трогается, цикл reload не возникает).
3. Иначе все новые значения (`uuid`, `password`, `reality_*`, `vless_decryption`, `name` по умолчанию) записываются одной транзакцией `uci.Edit` (`/etc/config/prohod` остаётся `0600`, блокировка libuci и защита от гонок через flock/rename внутри `uci.Edit`). Непустые пользовательские значения не перезаписываются; при изменении `reality_private_key` или приватного ключа `vless_decryption` публичные части детерминированно перевычисляются из приватного ключа (никогда не рассинхронизируются).

Чтобы перевыпустить ключ/пароль из LuCI — очистить поле и сделать Save & Apply. В диагностике (`show_config`) новые поля (`password`, `uuid`, `reality_private_key`, `vless_decryption` и т.д.) маскируются; в sing-box JSON маскируются `decryption` и `private_key` внутри `inbounds`, а выдача `server_links` намеренно содержит секреты клиентов и доступна только по read-команде `run`.

## Маршрутизация трафика клиентов сервера

Тег inbound: `prohod-srv-<имя секции>`. Серверные inbound добавляются в правило `sniff`, чтобы правила по доменам видели имена; при `disable_quic` для них добавляется `reject` QUIC. Общие правила маршрутизации LAN (`inbound` = прозрачный прокси) тегов серверов не получают — серверные правила отдельные, идут до общих правил секций и начинаются с per-client переопределений:

- Per-client `direct`/`section` матчат `"inbound": "<tag>", "auth_user": "<Username>"`. Используется именно `auth_user` (`option.RawDefaultRule.AuthUser`, JSON-тег `auth_user`), потому что поле `user` (`User`) в sing-box означает системного пользователя процесса и отвергается правилом маршрутизации. Значение `metadata.User` протокольные inbound заполняют из имени пользователя (`name`/`username`, для `auth.User` — username, для mieru — `UserName`).
- `routing_mode: direct` — catch-all правило сервера в `direct-out`.
- `routing_mode: section` — catch-all в селектор `routing_section`.
- `routing_mode: rules` — клоны всех правил списков и портов каждого включённого маршрутизирующегося правила (`rule_set`, `port`/`port_range`, включая секции только из портов; без `source_ip_cidr` устройств LAN и с `inbound` сервера), затем catch-all на `routing_section` (если задан) или `direct-out`. Так клиенты сервера не проваливаются в чужие правила по IP источника или общий `final` и сохраняют сужение по портам секции.

Петля невозможна благодаря общему `route.default_mark = OutboundMark` (`0x200000`) на соединения sing-box: их пакеты пропускаются мимо TPROXY в `mangle_output` как и остальные исходящие движка.

## Открытие портов без `/etc/config/firewall` UCI

`plan` заполняет `dataplane.Intent.ServerPorts` только для включённых серверов с `open_firewall = 1`. Матрица транспортов:

- UDP только: `hysteria2`, `tuic`; `mieru` с `transport UDP`; `trusttunnel` с `network udp`.
- TCP только: `vless`, `trojan`, `vmess`, `anytls`, `mixed`, `http`, `socks` (inbound SOCKS в движке TCP-only); `mieru` с `TCP`; `trusttunnel` с `tcp`.
- TCP и UDP: `shadowsocks`, `trusttunnel` с `tcp_udp`.

Порты открываются через сгенерированный include-файл fw4 `/usr/share/nftables.d/chain-pre/input/31-prohod-servers.nft` (`firewall.SyncServerPorts`), а не отдельной базовой chain. В `ruleset.uc` fw4 каталог `/usr/share/nftables.d/chain-pre/input/*.nft` вставляется командой `include` прямо внутрь тела chain `input` сразу после принятия loopback и до `ct state vmap`, переходов в зоны и политики `policy drop`. Поэтому правила вида:

`meta l4proto tcp tcp dport { 443, 8443 } iifname { "br-lan", "pppoe-wan" } fib daddr type local counter accept comment "prohod: vpn server ports"`

(для одного порта или интерфейса — без фигурных скобок; имена интерфейсов строго проверяются по `A-Za-z0-9_.:@-` и берутся в кавычки; группа, у которой все интерфейсы невалидны, отбрасывается целиком и никогда не расширяется до всех интерфейсов) принимают пакет внутри самой chain `input` fw4. Отдельная базовая chain здесь не подходит: verdict `accept` в одной базовой chain не останавливает обход следующих базовых chain того же хука, и пакет всё равно попал бы в `policy drop` chain `input` fw4.

Файл пишется атомарно (временный файл в том же каталоге + `rename`, права `0644`) только при изменении содержимого. Если открытых портов нет, файл удаляется. Только когда содержимое или наличие файла действительно изменилось и таблица `inet fw4` загружена (`nft list table inet fw4`), Prohod выполняет `/etc/init.d/firewall reload` (массив argv без оболочки). Ошибка reload только логируется и не валит запуск Prohod: файл уже лежит на диске и порты откроются при следующей загрузке fw4. При чистой остановке демона (`firewall.Remove`) include удаляется с reload fw4 (если он запущен); при удалении пакета `prerm` удаляет файл (кроме обновления: `PKG_UPGRADE`/`$1 = upgrade`), а `postrm` перезагружает fw4 при отсутствии файла. `/etc/config/firewall` UCI, статический `30-prohod.nft` и ACL `firewall` не используются. Проверено исходниками `firewall4` (`root/usr/share/firewall4/templates/ruleset.uc`, `fw4.uc`) и kernel-тестом `TestServerPortsFw4IncludeKernel` в изолированном network namespace.

## Команда `server_links` и ссылки

- `ctl`: `server_links`, `Class: Read`, `InProcess: true`, формат JSON `Compact`.
- Вызывается через существующий ubus `prohod` → `run` с `params: []` (все серверы/клиенты), `[server]` (один сервер) или `[server, public_address]` (переопределение адреса для ссылок на лету без записи в UCI). Никаких изменений ACL, `WRITE_COMMANDS` или `file.exec` не требуется.
- Возвращает массив `{server_name, server_label, client_name, protocol, label, url, outbound_json, disabled?, error?}`. Отключённые серверы/клиенты помечены `disabled: true` (у анонимного сервера — один элемент для открытого прокси). При отсутствии `public_address` в `error` пишется понятная причина, а `0.0.0.0`/`::` в ссылки никогда не подставляются.
- Форматы: `vless://` (TCP `type=tcp`, `flow`, `encryption`, TLS/Reality параметры), `trojan://`, SIP002 `ss://<base64url(method:pass)>` (UTF-8/percent безопасно), `vmess://` (base64 JSON v2), `hysteria2://`, `tuic://`, `anytls://`, `tt://?<base64url TLV v2>` (точный TLV writer под декодер `common/sharelink`), `mierus://...?profile=...&port=...&protocol=...`, `socks5://` / `http://`. Для каждого клиента также отдаётся `outbound_json` (sing-box outbound с `tag`).

## LuCI модуль `view/prohod/servers.js`

Экспортирует `createServersContent(section)` (GridSection типа `server`), `createServerClientsContent(clientSection, serverFilter?)` (GridSection типа `server_client`; `serverFilter` — строка или функция `(server, id) => bool`), `serverAdded(name)`, `clientAdded(name, server?)`, `openLinksModal(serverName, onlyClientName?)` и чистые валидаторы.

Пример подключения координатором в `prohod.js` (два отдельных таба):

```js
"require view.prohod.servers as vpnservers";
// внутри render():
const vpnServers = prohodMap.section(form.GridSection, "server", _("VPN Servers"), _("In-router VPN servers"));
vpnServers.hidetitle = true;
vpnServers.anonymous = true;
vpnServers.addremove = true;
vpnServers.sortable = false;
vpnservers.createServersContent(vpnServers);
gridSection(vpnServers, "srv", { added: (name) => vpnservers.serverAdded(name) });

const vpnClients = prohodMap.section(form.GridSection, "server_client", _("VPN Clients"), _("Accounts of VPN servers"));
vpnClients.hidetitle = true;
vpnClients.anonymous = true;
vpnClients.addremove = true;
vpnClients.sortable = false;
vpnservers.createServerClientsContent(vpnClients);
gridSection(vpnClients, "cl", { added: (name) => vpnservers.clientAdded(name) });
```

Если оба грида ставятся на один таб, `server_client` грид можно сделать вложенным `SectionValue` или дать разные `.sectiontype`/якоря по стандартному правилу LuCI (иначе имена табов LuCI совпадут по `sectiontype` — отдельные табы проще). Все модальные поля — `taboption` с `retain` согласно видимости, скрытые `security`/`allow_anonymous` не сохраняются (`retain = false`), поэтому смена протокола не тащит чужую открытость.

## Ограничения текущей версии

- Транспорт VLESS/Trojan/VMess — TCP (`type=tcp`); `ws`/`grpc` в модели не добавлены.
- `tt://` передаёт один выбранный протокол (`network tcp_udp` в ссылке отдаёт HTTP/2; OutboundJSON тоже HTTP/2). Клиенту, которому нужен QUIC к `tcp_udp`, стоит выбрать `network = udp` или явно включить `quic` в OutboundJSON.
- `traffic_pattern` mieru передаётся в inbound и OutboundJSON, но не в `mierus://` (формат ссылки требует base64 protobuf `TrafficPattern`, а не произвольного бинарного текста).
