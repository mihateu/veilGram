# Telegram Android (VPN-Subscription Bypass Edition)

Форк официального клиента [`DrKLO/Telegram`](https://github.com/DrKLO/Telegram) для Android со встроенным изолированным обходом блокировок на базе `Xray-core` (`libxray.aar`), поддержкой VoIP-звонков через SOCKS5 `UDP ASSOCIATE`, адаптивным энергосбережением для GMS + Huawei HMS и децентрализованным управлением подписками через криптографический `manifest.json`.

> Весь код новой подсистемы изолирован в модуле [`TMessagesProj_Modules/vpnbypass`](TMessagesProj_Modules/vpnbypass), нативном слое [`TMessagesProj/jni/voip/VpnSocks5*`](TMessagesProj/jni/voip/VpnSocks5Transport.h), каталогах [`tools/`](tools), [`scripts/`](scripts), [`docs/`](docs) и минимальных точках интеграции в upstream (без правки git-сабмодулей `tgcalls`, `webrtc`, `td`).

---

## 1. Обзор проекта и возможности

- **App-internal обход без `android.net.VpnService`:** туннелируется только трафик самого клиента Telegram (MTProto, медиа, VoIP-звонки и встроенный WebView / Mini Apps). Другие приложения на устройстве не затрагиваются, системный VPN-профиль Android не создаётся и не конфликтует с внешними VPN.
- **Поддерживаемые протоколы (`Xray-core`):** `VLESS` (`TCP`/Vision, `gRPC`, `WebSocket`, `XHTTP`, `TLS` и `REALITY`), `Hysteria2` (`udpHop`, `salamander`), `Trojan`, `VMess`, `Shadowsocks`, `WireGuard`.
- **Форматы подписок:** списки URI, Base64 (включая dirty/unpadded Base64), Clash / Mihomo YAML, Sing-box JSON, Xray JSON.
- **Двухэтапный выбор узла (`TwoStageNodeSelector`):**
  1. **Этап 1:** многопоточный замер TCP/HTTP RTT и отбор лучших кандидатов (до 6 узлов с минимальным пингом).
  2. **Этап 2:** реальная проверка Telegram MTProto (`req_pq_multi → resPQ` к Telegram DC2/DC4) и UDP-релея через каждый кандидат. Узлы, заблокированные со стороны Telegram (например, российские/зарезанные серверы), отсеиваются в 6-часовой per-network негативный кэш (`blocked_for_tg`).
- **Полная поддержка чатов, медиа, VoIP и WebView:**
  - Чат и медиа работают через локальный аутентифицированный SOCKS5-инбаунд `Xray-core`.
  - 1-на-1 и групповые VoIP-звонки маршрутизируются через нативный C++ декоратор `VpnSocks5SocketServer` поверх `webrtc::SocketServer` с поддержкой SOCKS5 `CONNECT` и `UDP ASSOCIATE` и принудительным отключением прямого P2P (`p2p_allowed = false`) при активном обходе.
  - Встроенный WebView (`BotWebViewContainer`) маршрутизируется через локальный аутентифицированный HTTP-инбаунд.
- **Автономность и Push-уведомления (единый GMS + HMS APK):**
  - Собирается универсальный APK `:TMessagesProj_AppHuawei:assembleAfatRelease` с поддержкой Firebase Cloud Messaging (GMS) и Huawei Push Kit (HMS).
  - При рабочих облачных пушах после выключения экрана и окончания активных передач/звонков клиент переходит в `SLEEPING_CLOUD_PUSH` (0% фонового расхода батареи на туннель) и просыпается по push-событию.
  - При сбое push-регистрации (`__FIREBASE_FAILED__` / `__HUAWEI_FAILED__`, например на сборке с кастомной подписью) автоматически включается fallback-режим `ACTIVE_KEEPALIVE`.
- **Устойчивость подписок и туннеля (`TunnelResiliencePolicy`):**
  - Плановое автообновление подписки по `refreshIntervalSec` (по умолчанию 6 часов / `21600` с; при ошибке — backoff `15` минут).
  - Экстренная перекачка подписки с зеркал/URL при провале всех закэшированных узлов.
  - Event-driven MTProto watchdog (`8s → 16s → 32s → 60s`) с бесшовным failover на резервный узел и защитой активных звонков от разрыва (hysteresis).
  - Автоматическое восстановление из состояния `ERROR_NO_TELEGRAM_NODES` (в том числе при смене сети или повторной проверке).
- **Удалённое управление подписками без backend-сервера:** публикация статического файла `manifest.json`, подписанного офлайн-ключом `Ed25519`, с индивидуальными слотами, зашифрованными `AES-256-GCM`.

---

## 2. Архитектура безопасности

- **Fail-Closed маршрутизация:** при включённом обходе и отсутствии активного здорового узла (прогрев, переключение, сон, отказ всех узлов) `tgnet` направляется на discard-порт `127.0.0.1:9`, а VoIP блокирует прямые сокеты — утечка реального IP пользователя в `DIRECT` исключена.
- **Loopback-only Xray + эфемерные RAM-креды:** локальные SOCKS5/HTTP инбаунды `Xray-core` привязываются строго к `127.0.0.1` на эфемерных портах с одноразовыми 256-битными `username`/`password` на каждую сессию (`SessionCredentials`), которые существуют только в оперативной памяти.
- **Шифрованное хранилище (`AndroidKeystoreVault`):** учётные данные подписки, URL и состояние анти-отката хранятся в `vpnbypass_vault.bin`, зашифрованном ключом `AndroidKeyStore` (`AES-256-GCM`).
- **Защита от SSRF и небезопасных конфигов:**
  - Внешние подписки парсятся в строгий AST (`OutboundNodeValidator`) без передачи сырого YAML/JSON в `Xray-core`. Запрещаются `allowInsecure=true` / `skip-cert-verify=true`, приватные/loopback/link-local/CGNAT-хосты, ограничены размер ответа (`2 MiB`) и YAML aliases (`maxAliasesForCollections(0)`).
  - В `XrayConfigSynthesizer` все приватные/локальные IPv4 и IPv6 CIDR (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `100.64.0.0/10`, `0.0.0.0/8`, `::1/128`, `fc00::/7`, `fe80::/10`) принудительно направляются в `blackhole`.
  - `DoHResolver` фильтрует приватные/зарезервированные IP-адреса через `OutboundNodeValidator.isForbiddenTargetHost`.
  - `CensorshipResistantFetcher` блокирует HTTPS → HTTP downgrade при редиректах и редиректы с внешних хостов на private/loopback/link-local адреса.
- **Защита `APP_ID` / `APP_HASH` нативного уровня:** [`tools/gen_native_credentials.py`](tools/gen_native_credentials.py) компилирует `TELEGRAM_APP_ID` и `TELEGRAM_APP_HASH` в `TMessagesProj/jni/voip/VpnApiCredentialsGenerated.h` с использованием случайных XOR-масок и битовой ротации (открытый текст не попадает в отслеживаемый `BuildVars.java` и `.rodata` бинарников).
- **Безопасное логирование:** `SafeLogger` редактирует прокси-URI, токены, UUID, пароли и внешние IP; `Xray-core` запускается с `"loglevel": "none"`.

---

## 3. Карта секретов и конфигов

| Файл / параметр | Назначение | Секрет? | Игнорируется / защита | Примечание |
| --- | --- | --- | --- | --- |
| `local.secrets.env` | Локальные `TELEGRAM_APP_ID` и `TELEGRAM_APP_HASH` | **Да** | `.gitignore`, `.dockerignore` | Задавайте права `chmod 600 local.secrets.env` |
| `TMessagesProj/jni/voip/VpnApiCredentialsGenerated.h` | Автогенерируемый C++ заголовок с обфусцированными `APP_ID`/`APP_HASH` | **Да** | `.gitignore`, `.dockerignore` | Создаётся скриптом `tools/gen_native_credentials.py`, проверка в CI запрещает его коммит |
| `sub-admin.secret.json` | Приватный ключ `Ed25519`, секреты клиентов и их URL | **Да** | `.gitignore` (`*.secret.json`), `.dockerignore` | Права `0600`; храните только на доверенной машине оператора |
| `manifest.json` | Публично раздаваемый подписанный манифест со слотами | Публичный для зеркал | `.gitignore`, `.dockerignore` | Игнорируется в Git/Docker, чтобы не светить локальный рабочий файл в репозитории |
| `VPN_OPERATOR_PUBKEY_HEX`, `VPN_MANIFEST_MIRRORS` | Публичный ключ Ed25519 (64 hex) и список HTTPS-зеркал | Нет | Вшиваются в APK (`BuildConfig`) | Передаются через env / Gradle `-P` / GitHub Secrets при сборке |
| `TMessagesProj/config/release.keystore` | Ключ подписи APK | **Для продакшена — да** | В репо лежит тестовый/upstream-ключ | Для реального релиза замените своим keystore и передавайте через `RELEASE_KEYSTORE_B64` |
| `TMessagesProj_AppHuawei/google-services.json`, `agconnect-services.json` | Клиентские конфиги Firebase и Huawei HMS | Нет (публичные client configs) | Отслеживаются в Git с `APP_PACKAGE` | Для собственных FCM/HMS пушей замените своими через `GOOGLE_SERVICES_JSON_B64` и `AGCONNECT_SERVICES_JSON_B64` |

---

## 4. Сборка APK

Во всех способах собирается единый APK-артефакт `:TMessagesProj_AppHuawei:assembleAfatRelease` (ABI: `arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64`).

### Способ 1: GitHub Actions ([`.github/workflows/build-apk.yml`](.github/workflows/build-apk.yml))

Workflow запускается вручную (`workflow_dispatch`), при push в ветки `main` / `feat/vpn-subscription-bypass` или тегах `v*`. Сначала выполняется `verify-and-test` (`tools/verify_project_integrity.py`), затем собирается `libxray.aar` и APK (артефакт `telegram-vpnbypass-afat-release-apk`).

Настройте секреты в **Settings → Secrets and variables → Actions**:

| GitHub Secret | Обязательность | Описание |
| --- | --- | --- |
| `VPN_OPERATOR_PUBKEY_HEX` | Для прод-манифеста | 64-символьный hex публичного ключа `Ed25519` из `sub_admin.py init` |
| `VPN_MANIFEST_MIRRORS` | Для прод-манифеста | HTTPS-URL зеркал `manifest.json` через запятую |
| `TELEGRAM_APP_ID` | Рекомендуется | Ваш `api_id` с <https://my.telegram.org> |
| `TELEGRAM_APP_HASH` | Рекомендуется | Ваш `api_hash` с <https://my.telegram.org> |
| `RELEASE_KEYSTORE_B64` | Для прод-релиза | `base64 -w0 path/to/release.keystore` |
| `RELEASE_STORE_PASSWORD` | Для прод-релиза | Пароль keystore |
| `RELEASE_KEY_ALIAS` | Для прод-релиза | Alias ключа подписи |
| `RELEASE_KEY_PASSWORD` | Для прод-релиза | Пароль ключа подписи |
| `GOOGLE_SERVICES_JSON_B64` | Опционально | `base64 -w0 path/to/google-services.json` для собственных FCM-пушей |
| `AGCONNECT_SERVICES_JSON_B64` | Опционально | `base64 -w0 path/to/agconnect-services.json` для собственных HMS-пушей |

### Способ 2: Docker ([`./scripts/build-local.sh --docker`](scripts/build-local.sh))

[`Dockerfile.build`](Dockerfile.build) включает JDK 17, Go 1.26, `gomobile`, Gradle 9.9.2, Android SDK 36, NDK `27.2.12479018` и CMake `3.22.1`. Файл [`.dockerignore`](.dockerignore) предотвращает попадание `local.secrets.env`, `*.secret.json`, `manifest.json` и сгенерированных секретных заголовков в слои образа.

> **Предупреждение о безопасности Docker:** значения, передаваемые в `docker build --build-arg` (`TELEGRAM_APP_ID`, `TELEGRAM_APP_HASH`, `RELEASE_STORE_PASSWORD`, `RELEASE_KEY_ALIAS`, `RELEASE_KEY_PASSWORD`), сохраняются в метаданных слоёв локального образа (`docker history`). Не публикуйте локально собранный Docker-образ в публичные registry.

```bash
export VPN_OPERATOR_PUBKEY_HEX="<64_hex_из_sub_admin_init>"
export VPN_MANIFEST_MIRRORS="https://cdn1.example.com/manifest.json,https://cdn2.example.com/manifest.json"
export TELEGRAM_APP_ID="12345678"
export TELEGRAM_APP_HASH="0123456789abcdef0123456789abcdef"
# Для прод-подписи предварительно положите свой release.keystore в TMessagesProj/config/
export RELEASE_STORE_PASSWORD="..."
export RELEASE_KEY_ALIAS="..."
export RELEASE_KEY_PASSWORD="..."

./scripts/build-local.sh --docker
```

Готовый APK будет экспортирован в каталог `build-out/`.

### Способ 3: Локальная сборка ([`./scripts/build-local.sh`](scripts/build-local.sh))

**Требования:**
- JDK 17
- Go 1.26+ (с `gomobile` / `gobind` — при отсутствии `scripts/build-libxray.sh` установит их автоматически)
- Android SDK 36 (`ANDROID_HOME` или `ANDROID_SDK_ROOT`)
- Android NDK `27.2.12479018` и CMake `3.22.1`
- `nasm` (для нативной сборки библиотек)
- Python 3.10+ и пакет `cryptography` (`python3 -m pip install cryptography`)

**Шаги:**

1. Создайте файл `local.secrets.env` в корне репозитория и ограничьте права доступа:
   ```bash
   cat <<'EOF' > local.secrets.env
   TELEGRAM_APP_ID=12345678
   TELEGRAM_APP_HASH=0123456789abcdef0123456789abcdef
   EOF
   chmod 600 local.secrets.env
   ```
2. Задайте публичный ключ оператора, зеркала и (для прод-сборки) параметры keystore, затем запустите сборку:
   ```bash
   export VPN_OPERATOR_PUBKEY_HEX="<64_hex_из_sub_admin_init>"
   export VPN_MANIFEST_MIRRORS="https://cdn1.example.com/manifest.json,https://cdn2.example.com/manifest.json"

   ./scripts/build-local.sh
   ```

Скрипт соберёт `TMessagesProj_Modules/vpnbypass/libs/libxray.aar` (4 ABI через `scripts/build-libxray.sh`), сгенерирует нативные учётные данные (`tools/gen_native_credentials.py`), выполнит `:TMessagesProj_AppHuawei:assembleAfatRelease` и скопирует APK в `build-out/`.

---

## 5. Удалённое управление подписками (`tools/sub-admin/sub_admin.py`)

Утилита [`tools/sub-admin/sub_admin.py`](tools/sub-admin/sub_admin.py) работает полностью офлайн (требуется Python 3.10+ и `cryptography`).

### 5.1. Инициализация ключей оператора (`init`)

```bash
python3 tools/sub-admin/sub_admin.py init \
  --state sub-admin.secret.json \
  --mirror https://cdn1.example.com/manifest.json \
  --mirror https://cdn2.example.com/manifest.json
```

Команда создаёт `sub-admin.secret.json` (`0600`) и выводит 64-символьный hex публичного ключа (`VPN_OPERATOR_PUBKEY_HEX`).

### 5.2. Выдача персонального приглашения `tgvpn://v1/...` (`issue`)

```bash
python3 tools/sub-admin/sub_admin.py issue \
  --state sub-admin.secret.json \
  --client alice \
  --sub-url "https://panel.example.com/sub/AliceSecretToken" \
  --backup-url "https://backup-panel.example.com/sub/AliceSecretToken"
```

Вывод: короткий ID слота `#xxxxxx` и ссылка `tgvpn://v1/...` для пользователя.

### 5.3. Импорт существующего URL панели (`import-url`)

Совместимо с **3x-ui, Marzban, Remnawave, PasarGuard, Hiddify, V2Board** — пользователь вставляет в приложение свой обычный `https://...` URL без перевыпуска ссылки:

```bash
python3 tools/sub-admin/sub_admin.py import-url \
  --state sub-admin.secret.json \
  --client bob \
  --sub-url "https://panel.example.com:8443/sub/BobToken123?flag=xray#MyVPN" \
  --backup-url "https://backup-panel.example.com:8443/sub/BobToken123?flag=xray"
```

### 5.4. Сборка и публикация `manifest.json` (`build-manifest`)

```bash
python3 tools/sub-admin/sub_admin.py build-manifest \
  --state sub-admin.secret.json \
  --out manifest.json \
  --ttl-days 30
```

Загрузите полученный `manifest.json` на все зеркала из `VPN_MANIFEST_MIRRORS`:
- **GitHub Pages / GitHub Gist (raw URL):** быстрый бесплатный хостинг статического JSON с HTTPS.
- **Cloudflare R2 / Workers:** отдача JSON с edge-кэшированием и высокой устойчивостью к блокировкам.
- **Amazon S3 / S3-совместимое объектное хранилище + CDN.**
- **Nginx / Caddy за CDN:** раздача статики с заголовком `Content-Type: application/json`.

### 5.5. Смена заблокированного домена, замена URL и отзыв доступа

- **Массовая ротация домена (`rotate-domain`):**
  ```bash
  python3 tools/sub-admin/sub_admin.py rotate-domain \
    --state sub-admin.secret.json \
    --from-host old-panel.example.com \
    --to-host new-panel.example.com
  python3 tools/sub-admin/sub_admin.py build-manifest --state sub-admin.secret.json --out manifest.json --ttl-days 30
  ```
- **Точечная замена URL одного клиента (`set-url`):**
  ```bash
  python3 tools/sub-admin/sub_admin.py set-url \
    --state sub-admin.secret.json \
    --client alice \
    --sub-url "https://eu2.example.com/sub/NewAliceToken"
  python3 tools/sub-admin/sub_admin.py build-manifest --state sub-admin.secret.json --out manifest.json --ttl-days 30
  ```
- **Мгновенный отзыв доступа (`revoke`):**
  ```bash
  python3 tools/sub-admin/sub_admin.py revoke \
    --state sub-admin.secret.json \
    --client bob
  python3 tools/sub-admin/sub_admin.py build-manifest --state sub-admin.secret.json --out manifest.json --ttl-days 30
  ```

### 5.6. Подключение подписки пользователем в приложении

1. **На экране входа (`LoginActivity`):** нажмите на иконку щита в верхней панели и вставьте ссылку `tgvpn://v1/...` или `https://...` URL подписки.
2. **В настройках авторизованного клиента:** откройте **Настройки → Данные и память → Настройки прокси → Обход блокировок (VPN-подписка)** (`ProxyListActivity`), вставьте ссылку в **«Ключ / URL подписки»** и включите тумблер **«Встроенный обход блокировок»**.

---

## 6. Проверка целостности, обновление upstream и правовые заметки

- **Проверка целостности, безопасности и тестов:**
  ```bash
  python3 -B tools/verify_project_integrity.py
  ```
  Запускает Java unit-тесты (`:TMessagesProj_Modules:vpnbypass:core`), Python-тесты (`tools/sub-admin` и `tools/test_gen_native_credentials.py`), нативные C++ ASan/UBSan тесты (`vpn_socks5_test`), а также проверяет чистоту сабмодулей, бюджет изоляции от upstream, отсутствие утечек секретов и совместимость с Android API 23.
- **Обновление до свежего `DrKLO/Telegram`:**
  ```bash
  ./scripts/update-upstream.sh
  ```
- **Подробное руководство оператора:** [`docs/OPERATOR_GUIDE.md`](docs/OPERATOR_GUIDE.md).
- **Требования Telegram API и лицензии:**
  1. Получите собственные [`api_id` и `api_hash`](https://core.telegram.org/api/obtaining_api_id) для вашего приложения.
  2. Не используйте название «Telegram» и стандартный логотип (белый бумажный самолётик в синем круге) при публичной дистрибуции модифицированного клиента — явно указывайте неофициальный статус сборки.
  3. Соблюдайте требования безопасности Telegram MTProto (<https://core.telegram.org/mtproto/security_guidelines>) и условия лицензии GPL (публикуйте исходный код ваших модификаций).
