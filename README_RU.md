<img src="docs/assets/veilgram-icon.png" width="96" alt="veilGram" />

# veilGram

🌐 **English:** [README.md](README.md) · **Русский:** README_RU.md

**veilGram** — неофициальный клиент Android для сети Telegram на базе [`DrKLO/Telegram`](https://github.com/DrKLO/Telegram) (`13.4.6`) со встроенным обходом блокировок на ядре `Xray-core` без использования системного `VpnService`.

Вы просто вставляете ссылку на вашу обычную VPN-подписку прямо в приложение — и Telegram (чаты, медиа, голосовые/видеозвонки и Mini Apps) работает независимо от системного VPN, не затрагивая трафик других приложений на устройстве.

`Пакет: io.github.mihateu.veilgram` · `База: DrKLO/Telegram 13.4.6` · `Ядро: Xray-core` · `Android 6.0+` · `GMS + Huawei HMS` · `Без VpnService`

---

## Содержание

- [Ключевые возможности](#ключевые-возможности)
- [Быстрый старт (подключение подписки)](#быстрый-старт-подключение-подписки)
- [Сборка собственного APK](#сборка-собственного-apk)
- [Удалённое управление подписками (для операторов)](#удалённое-управление-подписками-для-операторов)
- [Безопасность и приватность](#безопасность-и-приватность)
- [Разработка, тесты и обновление upstream](#разработка-тесты-и-обновление-upstream)
- [Лицензия и требования Telegram API](#лицензия-и-требования-telegram-api)

---

## Ключевые возможности

- **Изолированная работа без `VpnService`:** туннелируется только трафик самого приложения Telegram (MTProto, медиа, звонки и встроенный WebView / Mini Apps). Системный VPN Android не создаётся — другие приложения работают напрямую или через ваш основной VPN без конфликтов.
- **Широкая поддержка протоколов и форматов подписок:**
  - Протоколы: `VLESS` (`TCP`/Vision, `gRPC`, `WebSocket`, `XHTTP`, `TLS`, `REALITY`), `Hysteria2` (`udpHop`, `salamander`), `Trojan`, `VMess`, `Shadowsocks`, `WireGuard`.
  - Форматы: списки URI, Base64 (включая нестандартный/недополненный Base64), Clash / Mihomo YAML, Sing-box JSON, Xray JSON.
- **Умный автовыбор сервера:** при обновлении подписки клиент сначала замеряет пинг до серверов, а затем выполняет реальную MTProto-проверку связи с дата-центрами Telegram — узлы, которые заблокированы со стороны Telegram, автоматически отсеиваются.
- **Устойчивость к сбоям и ротации серверов:**
  - Фоновое автообновление подписки (по умолчанию раз в 6 часов) и автоматическая перекачка при отказе всех закэшированных узлов.
  - Встроенный watchdog следит за доступностью MTProto и при обрыве бесшовно переключается на резервный сервер, стараясь не разрывать активные звонки.
- **Звонки и Mini Apps через прокси:** 1-на-1 и групповые VoIP-звонки идут через локальный SOCKS5-туннель с поддержкой `UDP ASSOCIATE` (прямой P2P при активном обходе отключается), а встроенный WebView и Mini Apps работают через локальный аутентифицированный HTTP-прокси.
- **Автономность и Push-уведомления (единый GMS + HMS APK):**
  - Один универсальный APK для устройств с Google Play Services (FCM) и Huawei (HMS Push Kit).
  - Когда облачные пуши работают, в режиме сна туннель отключается (нулевой фоновый расход батареи) и просыпается по входящему push-событию.
  - Если облачные пуши недоступны (например, на сборке со своей подписью без собственного Firebase/AGC проекта), клиент автоматически включает лёгкий фоновый keepalive для доставки уведомлений.
- **Удалённое управление подписками без backend-сервера:** при необходимости оператор может публиковать статический `manifest.json`, подписанный офлайн-ключом `Ed25519`, со слотами пользователей, зашифрованными индивидуальными ключами `AES-256-GCM`. Это позволяет менять заблокированный домен панели или отзывать доступ без пересборки APK.

---

## Быстрый старт (подключение подписки)

Подключить подписку можно как до авторизации, так и внутри уже настроенного приложения:

1. **На экране входа:** нажмите на **иконку щита** в правом верхнем углу экрана.
2. **В авторизованном приложении:** откройте **Настройки → Данные и память → Настройки прокси → Обход блокировок (VPN-подписка)**.
3. Вставьте ссылку подписки и включите обход:
   - обычную ссылку `https://...` (совместимо с панелями **3x-ui**, **Marzban**, **Remnawave**, **PasarGuard**, **Hiddify**, **V2Board**);
   - или персональный ключ-приглашение формата `tgvpn://v1/...`.

---

## Сборка собственного APK

> **Обязательно перед сборкой:** получите собственные `api_id` и `api_hash` на <https://my.telegram.org>. Без собственных ключей API Telegram сервер вернёт ошибку `API_ID_PUBLISHED_FLOOD` и не позволит авторизоваться.

Во всех способах ниже собирается единый универсальный релизный APK (`:TMessagesProj_AppHuawei:assembleAfatRelease`, `APP_PACKAGE=io.github.mihateu.veilgram`) под 4 ABI (`arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64`) с поддержкой GMS и HMS.

### Способ 1 — GitHub Actions (рекомендуется, без установки Android SDK)

1. Сделайте fork репозитория и перейдите в **Settings → Secrets and variables → Actions** (раздел *Repository secrets*).
2. Добавьте нужные секреты:
   - **Обязательные для входа в Telegram:**
     - `TELEGRAM_APP_ID` — ваш числовой `api_id` с <https://my.telegram.org>
     - `TELEGRAM_APP_HASH` — ваш `api_hash` с <https://my.telegram.org>
   - **Для постоянной релизной подписи APK (рекомендуется для обновлений поверх установленного APK):**
     - `RELEASE_KEYSTORE_B64` — содержимое keystore в одну строку (`base64 -w0 path/to/release.keystore`)
     - `RELEASE_STORE_PASSWORD` — пароль хранилища ключей
     - `RELEASE_KEY_ALIAS` — alias ключа
     - `RELEASE_KEY_PASSWORD` — пароль ключа
   - **Опционально (для удалённого манифеста и собственных FCM/HMS пушей):**
     - `VPN_OPERATOR_PUBKEY_HEX` — 64-символьный hex публичного ключа `Ed25519` (из `sub_admin.py init`)
     - `VPN_MANIFEST_MIRRORS` — HTTPS-URL зеркал `manifest.json` через запятую
     - `GOOGLE_SERVICES_JSON_B64` — ваш `google-services.json` в Base64 (`base64 -w0`)
     - `AGCONNECT_SERVICES_JSON_B64` — ваш `agconnect-services.json` в Base64 (`base64 -w0`)
3. Перейдите во вкладку **Actions**, запустите workflow **Build Unified VPN-Bypass APK** (`workflow_dispatch`, также запускается при push в `main` / `feat/vpn-subscription-bypass` и тегах `v*`).
4. После завершения сборки скачайте артефакт **`telegram-vpnbypass-afat-release-apk`**.

### Способ 2 — Docker

Использует [`Dockerfile.build`](Dockerfile.build) (JDK 17, Go 1.26, `gomobile`, Gradle 9.9.2, Android SDK 36, NDK `27.2.12479018`, CMake `3.22.1`) и скрипт [`scripts/build-local.sh`](scripts/build-local.sh):

```bash
export TELEGRAM_APP_ID="12345678"
export TELEGRAM_APP_HASH="0123456789abcdef0123456789abcdef"

# Для продакшен-подписи укажите RELEASE_KEYSTORE_PATH на приватный keystore вне репозитория (или положите в TMessagesProj/config/release.keystore) и задайте:
# export RELEASE_KEYSTORE_PATH="/path/to/private-release.keystore"
# export RELEASE_STORE_PASSWORD="..."
# export RELEASE_KEY_ALIAS="..."
# export RELEASE_KEY_PASSWORD="..."

# Опционально для удалённого манифеста:
# export VPN_OPERATOR_PUBKEY_HEX="<64_hex_ключа_Ed25519>"
# export VPN_MANIFEST_MIRRORS="https://cdn1.example.com/manifest.json,https://cdn2.example.com/manifest.json"

./scripts/build-local.sh --docker
```

Готовый APK экспортируется в каталог `build-out/` через Docker BuildKit (`--target export`), а секреты (`TELEGRAM_APP_ID`, `TELEGRAM_APP_HASH`, пароли и `RELEASE_KEYSTORE_PATH`) передаются через `--secret`-монтирование BuildKit и не попадают в слои образа или `docker history`.

### Способ 3 — Локальная сборка

**Требования:**
- **JDK 17**
- **Go 1.26+** (`scripts/build-libxray.sh` автоматически доустановит `gomobile` / `gobind`, если их нет в `PATH`)
- **Android SDK 36** (`ANDROID_HOME` или `ANDROID_SDK_ROOT`)
- **Android NDK `27.2.12479018`** и **CMake `3.22.1`**
- **`nasm`** (требуется при сборке нативных зависимостей)
- **Python 3.10+** и пакет `cryptography` (`python3 -m pip install cryptography`)

**Шаги:**

1. Клонируйте репозиторий вместе с подмодулями:
   ```bash
   git clone --recursive <URL_репозитория>
   cd veilGram
   ```
2. Создайте файл `local.secrets.env` в корне репозитория и ограничьте доступ к нему:
   ```bash
   cat <<'EOF' > local.secrets.env
   TELEGRAM_APP_ID=12345678
   TELEGRAM_APP_HASH=0123456789abcdef0123456789abcdef
   EOF
   chmod 600 local.secrets.env
   ```
3. Запустите сборку (при необходимости укажите переменные для прод-подписи и удалённого манифеста):
   ```bash
   ./scripts/build-local.sh
   ```

Скрипт соберёт `TMessagesProj_Modules/vpnbypass/libs/libxray.aar`, сгенерирует обфусцированный нативный заголовок с ключами API, соберёт `:TMessagesProj_AppHuawei:assembleAfatRelease` и положит готовый APK в `build-out/`.

---

## Удалённое управление подписками (для операторов)

Эта возможность опциональна и нужна администраторам/VPN-операторам, которые раздают свою сборку пользователям: она позволяет без собственного backend-сервера и без пересборки APK **менять заблокированный домен панели**, **выдавать персональные доступы** и **отзывать подписки**.

Утилита [`tools/sub-admin/sub_admin.py`](tools/sub-admin/sub_admin.py) работает полностью офлайн (нужен Python 3.10+ и `cryptography`):

1. **Инициализация ключей оператора (`init`):**
   ```bash
   python3 tools/sub-admin/sub_admin.py init \
     --state sub-admin.secret.json \
     --mirror https://cdn1.example.com/manifest.json \
     --mirror https://cdn2.example.com/manifest.json
   ```
   Создаёт `sub-admin.secret.json` (`0600`) и выводит 64-символьный hex публичного ключа (`VPN_OPERATOR_PUBKEY_HEX`), который нужно вшить в APK при сборке.
2. **Выдача персонального ключа `tgvpn://v1/...` (`issue`):**
   ```bash
   python3 tools/sub-admin/sub_admin.py issue \
     --state sub-admin.secret.json \
     --client alice \
     --sub-url "https://panel.example.com/sub/AliceSecretToken" \
     --backup-url "https://backup-panel.example.com/sub/AliceSecretToken"
   ```
3. **Привязка существующего URL панели (`import-url`)** — пользователь просто вставляет свой обычный `https://...` URL (3x-ui, Marzban, Remnawave, PasarGuard, Hiddify, V2Board):
   ```bash
   python3 tools/sub-admin/sub_admin.py import-url \
     --state sub-admin.secret.json \
     --client bob \
     --sub-url "https://panel.example.com:8443/sub/BobToken123?flag=xray#MyVPN" \
     --backup-url "https://backup-panel.example.com:8443/sub/BobToken123?flag=xray"
   ```
4. **Сборка и публикация подписанного `manifest.json` (`build-manifest`):**
   ```bash
   python3 tools/sub-admin/sub_admin.py build-manifest \
     --state sub-admin.secret.json \
     --out manifest.json \
     --ttl-days 30
   ```
   Загрузите `manifest.json` на все указанные зеркала:
   - **GitHub Pages / GitHub Gist (raw URL)** — быстрый статический HTTPS-хостинг;
   - **Cloudflare R2 / Workers** — раздача JSON с edge-кэшированием;
   - **Amazon S3 / S3-совместимое хранилище + CDN**;
   - **Nginx / Caddy за CDN** — статика с `Content-Type: application/json`.
5. **Оперативное управление после выдачи APK** (после каждой операции пересоберите и залейте `manifest.json`):
   - Массовая смена домена панели (`rotate-domain`):
     ```bash
     python3 tools/sub-admin/sub_admin.py rotate-domain \
       --state sub-admin.secret.json \
       --from-host old-panel.example.com \
       --to-host new-panel.example.com
     ```
   - Точечная замена URL одного клиента (`set-url`):
     ```bash
     python3 tools/sub-admin/sub_admin.py set-url \
       --state sub-admin.secret.json \
       --client alice \
       --sub-url "https://eu2.example.com/sub/NewAliceToken"
     ```
   - Отзыв доступа (`revoke`):
     ```bash
     python3 tools/sub-admin/sub_admin.py revoke \
       --state sub-admin.secret.json \
       --client bob
     ```

Подробная инструкция для операторов находится в [`docs/OPERATOR_GUIDE_RU.md`](docs/OPERATOR_GUIDE_RU.md).

---

## Безопасность и приватность

- **Без `VpnService` и перехвата чужого трафика:** обход работает исключительно внутри процесса приложения.
- **Fail-Closed маршрутизация:** при включённом обходе и отсутствии активного здорового узла (прогрев, переключение, сбой всех узлов, сон) трафик Telegram направляется на discard-порт `127.0.0.1:9`, а прямые сокеты VoIP блокируются — утечка реального IP в `DIRECT` исключена.
- **Loopback-only `Xray-core` с эфемерными RAM-кредами:** локальные SOCKS5 и HTTP инбаунды слушаются строго на `127.0.0.1` со случайными портами и одноразовыми 256-битными логином и паролем на каждую сессию, существующими только в оперативной памяти.
- **Локальное шифрование:** URL подписки, секреты и защита от отката версии манифеста хранятся в бинарном хранилище, зашифрованном ключом `AndroidKeyStore` (`AES-256-GCM`).
- **Защита от SSRF и сетевых утечек:**
  - В конфигурации `Xray-core` все приватные, loopback, link-local и CGNAT CIDR (IPv4 и IPv6) принудительно направляются в `blackhole`.
  - Встроенный DoH-резолвер и HTTP-загрузчик подписок блокируют приватные/зарезервированные IP-адреса, HTTPS → HTTP downgrade и редиректы на внутренние адреса, а также ограничивают размер ответов (`2 MiB`) и YAML aliases.
  - Флаг `allowInsecure` / `skip-cert-verify` поддерживается для совместимости с подписками `Hysteria2` и `TLS` (для `REALITY` всегда игнорируется).
- **Обфускация `APP_ID` и `APP_HASH`:** [`tools/gen_native_credentials.py`](tools/gen_native_credentials.py) упаковывает ключи Telegram API в генерируемый заголовок `VpnApiCredentialsGenerated.h` с XOR-масками и битовой ротацией, не сохраняя их в открытом виде в `BuildVars.java`.
- **Редактирование логов:** `SafeLogger` маскирует прокси-URI, токены, UUID, пароли и IP-адреса; `Xray-core` запускается с `"loglevel": "none"`.
- **Гигиена репозитория:** секретные и локальные файлы (`local.secrets.env`, `*.secret.json`, `manifest.json`, `TMessagesProj/jni/voip/VpnApiCredentialsGenerated.h`) исключены через [`.gitignore`](.gitignore) и [`.dockerignore`](.dockerignore). В репозитории находятся только стандартный тестовый `TMessagesProj/config/release.keystore` и шаблонные клиентские конфиги пушей от upstream — перед публичным релизом замените их собственными.

---

## Разработка, тесты и обновление upstream

### Структура проекта

- [`TMessagesProj_Modules/vpnbypass/`](TMessagesProj_Modules/vpnbypass) — основной Android- и Java-модуль подсистемы обхода (парсер подписок, `Xray-core` wrapper, селектор узлов, контроллер жизненного цикла, UI, обёртка `go-xray`).
- [`TMessagesProj/jni/voip/`](TMessagesProj/jni/voip) (`VpnSocks5*`, `tests/`) — нативный C++ транспорт SOCKS5 (`CONNECT` / `UDP ASSOCIATE`) для звонков и unit-тесты с ASan/UBSan.
- [`tools/`](tools) — скрипты генерации нативных ключей API, CLI оператора (`tools/sub-admin/`) и комплексный верификатор целостности проекта.
- [`scripts/`](scripts) — скрипты сборки `libxray.aar`, локальной/Docker-сборки APK и обновления upstream.
- [`docs/`](docs) — руководство оператора и документация проекта.

### Проверка целостности и тесты

Перед коммитами или после слияния обновлений запускайте единый верификатор:

```bash
python3 -B tools/verify_project_integrity.py
```

Он выполняет 6 групп проверок:
1. Java unit-тесты (`:TMessagesProj_Modules:vpnbypass:core`).
2. Python unit-тесты (`tools/sub-admin` и `tools/test_gen_native_credentials.py`).
3. Нативные C++ тесты `vpn_socks5_test` под ASan/UBSan.
4. Целостность git-сабмодулей (сабмодули `tgcalls`, `webrtc`, `td` не модифицированы).
5. Бюджет изоляции изменений от upstream (только изолированные каталоги и утверждённые точки интеграции).
6. Инварианты безопасности, отсутствие закоммиченных секретов, совместимость с Android API 23 и наличие сборочных артефактов.

### Обновление до актуального `DrKLO/Telegram`

```bash
./scripts/update-upstream.sh
```

Скрипт подтянет `upstream/master`, выполнит `git rebase`, синхронизирует сабмодули и прогонит `verify_project_integrity.py`.

---

## Лицензия и требования Telegram API

- Проект (`veilGram`) является неофициальным клиентом для сети Telegram на базе исходного кода [`DrKLO/Telegram`](https://github.com/DrKLO/Telegram) и распространяется по лицензии **GNU GPLv2** (см. [`LICENSE`](LICENSE)). При распространении модифицированных сборок вы обязаны публиковать исходный код ваших изменений.
- Клиент уже использует собственное название (**`veilGram`**), идентификатор пакета (**`APP_PACKAGE=io.github.mihateu.veilgram`**) и собственный логотип; если вы собираете и публикуете собственный форк, выберите для него собственные название, `APP_PACKAGE` и иконку.
- При создании собственной сборки обязательно используйте собственные `api_id` и `api_hash` с <https://my.telegram.org> и соблюдайте [правила безопасности Telegram MTProto](https://core.telegram.org/mtproto/security_guidelines).
