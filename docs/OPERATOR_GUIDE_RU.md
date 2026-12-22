# Руководство оператора: встроенный VPN-обход и управление подписками

🌐 **English:** [OPERATOR_GUIDE.md](OPERATOR_GUIDE.md) · **Русский:** OPERATOR_GUIDE_RU.md

Этот документ описывает полный цикл эксплуатации **veilGram** — форка Android-клиента Telegram (`APP_PACKAGE=io.github.mihateu.veilgram`) со встроенным изолированным Xray-ядром (без `VpnService`, без перехвата трафика других приложений): от генерации ключей оператора и выдачи доступов пользователям до удалённой смены домена панели, сборки единого GMS+HMS APK и обновления на новые версии официального `DrKLO/Telegram`.

---

## 1. Архитектура безопасности в двух словах

- **Локальный контур:** Xray-core (`libxray.aar`) запускается внутри процесса приложения, слушает только `127.0.0.1` с одноразовыми случайными логином/паролем на каждую сессию и маршрутизирует только трафик самого Telegram (MTProto, звонки WebRTC/tgvoip и встроенный WebView).
- **Zero-fallback (fail-closed):** при включённом обходе и недоступности узлов весь трафик Telegram направляется в `127.0.0.1:9` (discard) — утечки на прямой IP пользователя невозможны.
- **Криптографический манифест (`manifest.json`):**
  - Весь файл подписывается офлайн-ключом оператора **Ed25519**. Публичный ключ (`VPN_OPERATOR_PUBKEY_HEX`) и резервные зеркала (`VPN_MANIFEST_MIRRORS`) вшиваются в APK на этапе сборки.
  - Для каждого пользователя выделяется анонимный слот `slot_id` (HMAC-SHA256), зашифрованный индивидуальным ключом **AES-256-GCM** (HKDF-SHA256 от секрета клиента и соли манифеста).
  - Зеркала (GitHub Gist/Pages, Cloudflare R2/Workers, S3, любой HTTPS/CDN) не видят ни URL подписки, ни идентификаторов пользователей.

---

## 2. Первоначальная настройка и генерация ключей оператора

Для работы CLI-утилиты требуется Python 3.10+ и пакет `cryptography`:

```bash
python3 -m pip install cryptography
```

### 2.1. Инициализация состояния и ключей Ed25519 (`init`)

Выполните на доверенной офлайн-машине (или локальном рабочем компьютере оператора):

```bash
python3 tools/sub-admin/sub_admin.py init \
  --state sub-admin.secret.json \
  --mirror https://cdn1.example.com/manifest.json \
  --mirror https://cdn2.example.com/manifest.json
```

- Скрипт создаст файл `sub-admin.secret.json` с правами `0600` (игнорируется правилом `*.secret.json` в `.gitignore`) и выведет в stdout **64-символьный hex публичного ключа Ed25519** (`VPN_OPERATOR_PUBKEY_HEX`).
- **Критически важно:** храните `sub-admin.secret.json` в безопасном месте и **никогда не добавляйте его в git-репозиторий**. При утере приватного ключа вы не сможете подписывать обновления манифеста для уже выпущенных APK.
- Для перезаписи существующего файла состояния передайте `--force` (только при полной переинициализации до раздачи APK).

### 2.2. Передача публичного ключа и зеркал в сборку APK

Значения передаются в Gradle/Docker/CI без ручного редактирования Java-кода:

- `VPN_OPERATOR_PUBKEY_HEX` — 64 hex-символа из вывода команды `init`.
- `VPN_MANIFEST_MIRRORS` — список зеркал `manifest.json` через запятую, например:
  `https://cdn1.example.com/manifest.json,https://cdn2.example.com/manifest.json`.

Модуль `TMessagesProj_Modules/vpnbypass/build.gradle` автоматически подставляет эти параметры в `BuildConfig` (`VpnBypassBuildConfig.OPERATOR_ED25519_PUBKEY_HEX` и `VpnBypassBuildConfig.DEFAULT_MANIFEST_MIRRORS`) через свойства Gradle (`-PVPN_OPERATOR_PUBKEY_HEX=...`) или переменные окружения.

---

## 3. Подключение пользователей (два сценария)

В клиенте veilGram пользователь открывает:
**Настройки → Данные и память → Настройки прокси → Обход блокировок (VPN-подписка)**
и нажимает **«Ключ / URL подписки»** (или сразу переходит к вводу, включив тумблер **«Встроенный обход блокировок»**).

### Вариант А: Персональный ключ-приглашение `tgvpn://v1/...` (`issue`)

Рекомендуется для новых пользователей: включает криптографический `client_secret`, начальный URL подписки и встроенные зеркала манифеста.

```bash
python3 tools/sub-admin/sub_admin.py issue \
  --state sub-admin.secret.json \
  --client alice \
  --sub-url "https://panel.example.com/sub/AliceSecretToken" \
  --backup-url "https://backup-panel.example.com/sub/AliceSecretToken"
```

Вывод команды:
- `#<6_символов_slot_id>` — короткий идентификатор слота (в таком же виде отображается в UI клиента как `Активна (#xxxxxx)`).
- `tgvpn://v1/...` — строка приглашения, которую вы отправляете пользователю.

### Вариант Б: Обычный URL подписки панели (`import-url`)

Совместимо с **3x-ui / Marzban / Remnawave / PasarGuard / Hiddify / V2Board**: пользователь может вставить в приложение свой привычный `https://...` URL подписки без перевыпуска ссылки!

Чтобы клиент, подключивший обычный `https://...` URL, получал удалённые обновления при блокировке домена панели, зарегистрируйте его URL в `sub-admin.secret.json`:

```bash
python3 tools/sub-admin/sub_admin.py import-url \
  --state sub-admin.secret.json \
  --client bob \
  --sub-url "https://panel.example.com:8443/sub/BobToken123?flag=xray#MyVPN" \
  --backup-url "https://backup-panel.example.com:8443/sub/BobToken123?flag=xray"
```

> Клиент вычисляет детерминированный `client_secret` из канонического пути и query (`raw_path + ?raw_query`, без схемы, домена, порта, завершающего `/` и `#fragment`). Благодаря этому даже если старый домен `panel.example.com` уже заблокирован, приложение найдёт свой зашифрованный слот в `manifest.json` на зеркалах и переключится на новый домен.

---

## 4. Публикация манифеста, смена домена и отзыв доступа

После любого изменения списка клиентов или их URL необходимо пересобрать подписанный `manifest.json` и выложить его на все зеркала из `VPN_MANIFEST_MIRRORS`.

### 4.1. Сборка и публикация `manifest.json` (`build-manifest`)

```bash
python3 tools/sub-admin/sub_admin.py build-manifest \
  --state sub-admin.secret.json \
  --out manifest.json \
  --ttl-days 30
```

- Каждая сборка автоматически увеличивает монотонный номер версии `v` (защита от rollback-атаки старым манифестом) и генерирует новую 16-байтную соль.
- Выгрузите полученный `manifest.json` на ваши HTTPS/CDN-зеркала (например, GitHub Pages, Cloudflare Worker/R2, Nginx за CDN). Размер подписки и манифеста в клиенте ограничен лимитом 2 МиБ.

### 4.2. Массовая смена заблокированного домена одной командой (`rotate-domain`)

Если домен панели `old-panel.example.com` заблокирован провайдерами, перенесите всех активных клиентов на `new-panel.example.com` (сохраняя пути, токены и порты, либо заменяя `host:port` целиком):

```bash
python3 tools/sub-admin/sub_admin.py rotate-domain \
  --state sub-admin.secret.json \
  --from-host old-panel.example.com \
  --to-host new-panel.example.com

python3 tools/sub-admin/sub_admin.py build-manifest \
  --state sub-admin.secret.json \
  --out manifest.json \
  --ttl-days 30
```

После выкладки `manifest.json` клиенты автоматически получат новый URL при плановом обновлении (или вручную по кнопке **«Проверить обновление подписки»**).

### 4.3. Точечная замена URL одного клиента (`set-url`)

```bash
python3 tools/sub-admin/sub_admin.py set-url \
  --state sub-admin.secret.json \
  --client alice \
  --sub-url "https://eu2.example.com/sub/NewAliceToken"

python3 tools/sub-admin/sub_admin.py build-manifest \
  --state sub-admin.secret.json \
  --out manifest.json \
  --ttl-days 30
```

### 4.4. Мгновенный отзыв доступа (`revoke`)

```bash
python3 tools/sub-admin/sub_admin.py revoke \
  --state sub-admin.secret.json \
  --client bob

python3 tools/sub-admin/sub_admin.py build-manifest \
  --state sub-admin.secret.json \
  --out manifest.json \
  --ttl-days 30
```

При получении манифеста со статусом `revoked` клиент очистит сохранённый ключ/подписку в Android Keystore и переведёт маршрутизацию обратно в `DIRECT`.

---

## 5. Настройка Telegram API, подписи APK и Push-уведомлений (GMS + HMS)

Собирается единый универсальный APK из модуля `:TMessagesProj_AppHuawei` (`afatRelease`, ABI: `arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64`), который автоматически выбирает Firebase Cloud Messaging (GMS) или Huawei Push Kit (HMS) при запуске.

1. **`APP_ID` и `APP_HASH` (`local.secrets.env` + нативная C++ обфускация, без правки `BuildVars.java`):**
   Зарегистрируйте собственное приложение на <https://my.telegram.org>, запишите `TELEGRAM_APP_ID` и `TELEGRAM_APP_HASH` в файл `local.secrets.env` в корне репозитория (`chmod 600 local.secrets.env`) и сгенерируйте нативный заголовок командой `python3 tools/gen_native_credentials.py` (вызывается автоматически в `scripts/build-local.sh`, `Dockerfile.build` и CI). Скрипт компилирует XOR/rotated-обфусцированные учётные данные в `TMessagesProj/jni/voip/VpnApiCredentialsGenerated.h` (в `.gitignore` и `.dockerignore`), не затрагивая отслеживаемый `BuildVars.java`. Для GitHub Actions задайте секреты репозитория `TELEGRAM_APP_ID` и `TELEGRAM_APP_HASH`.
2. **Ключ подписи APK (`RELEASE_KEYSTORE_PATH`, по умолчанию `TMessagesProj/config/release.keystore`):**
   Сгенерируйте постоянный релизный keystore вне отслеживаемого репозитория (утеря keystore сделает невозможным обновление APK поверх установленной версии без переустановки):
   ```bash
   keytool -genkeypair -v \
     -keystore /path/to/private-release.keystore \
     -alias my-release-key \
     -keyalg RSA -keysize 2048 -validity 10000
   ```
   Укажите путь в `RELEASE_KEYSTORE_PATH`, а пароли и alias — через `RELEASE_STORE_PASSWORD`, `RELEASE_KEY_ALIAS`, `RELEASE_KEY_PASSWORD` (или секреты GitHub Actions `RELEASE_KEYSTORE_B64`, `RELEASE_STORE_PASSWORD`, `RELEASE_KEY_ALIAS`, `RELEASE_KEY_PASSWORD`). Файлы `*.keystore` исключены через `.gitignore` и `.dockerignore`.
3. **Firebase (`TMessagesProj_AppHuawei/google-services.json`) и Huawei (`TMessagesProj_AppHuawei/agconnect-services.json`):**
   - Для работы FCM-пушей со своим `APP_PACKAGE` (по умолчанию `io.github.mihateu.veilgram`) и SHA-256 подписи замените `google-services.json` из Firebase Console (секрет `GOOGLE_SERVICES_JSON_B64` в CI).
   - Для HMS-пушей на устройствах Huawei без GMS обновите `agconnect-services.json` из AppGallery Connect (секрет `AGCONNECT_SERVICES_JSON_B64`).
4. **Поведение при кастомной подписи и на Huawei/Honor (EMUI / HarmonyOS):**
   - Если облачные пуши недоступны (например, на форке с кастомной подписью без собственного Firebase/AGC проекта сервер Telegram возвращает ошибку регистрации пуша `__FIREBASE_FAILED__` или `__HUAWEI_FAILED__`), `VpnBypassController` автоматически переводит фоновое состояние в **`ACTIVE_KEEPALIVE`** (`NotificationsService` поддерживает лёгкий MTProto-канал через прокси, чтобы сообщения продолжали приходить).
   - На устройствах Huawei/Honor и при сбое push-регистрации в меню **Обход блокировок (VPN-подписка)** появляется пункт **«Разрешить работу уведомлений в фоне»** (`HuaweiPowerGenieHelper`), открывающий системные настройки автозапуска / исключения оптимизации батареи.

---

## 6. Сборка единого APK

### 6.1. Через Docker (рекомендуется для воспроизводимости)

`Dockerfile.build` содержит Go 1.26, `gomobile`, JDK 17, Gradle 9.9.2, Android SDK 36, NDK `27.2.12479018` и CMake `3.22.1`.

```bash
export VPN_OPERATOR_PUBKEY_HEX="<64_hex_из_sub_admin_init>"
export VPN_MANIFEST_MIRRORS="https://cdn1.example.com/manifest.json,https://cdn2.example.com/manifest.json"
# Опционально (передаются безопасно через BuildKit --secret):
export TELEGRAM_APP_ID="12345678"
export TELEGRAM_APP_HASH="0123456789abcdef0123456789abcdef"
export RELEASE_KEYSTORE_PATH="/path/to/private-release.keystore"
export RELEASE_STORE_PASSWORD="..."
export RELEASE_KEY_ALIAS="..."
export RELEASE_KEY_PASSWORD="..."

./scripts/build-local.sh --docker
```

Готовый APK экспортируется напрямую в `build-out/` через BuildKit (`--target export --output type=local,dest=build-out`).

### 6.2. На локальной машине (без Docker)

Убедитесь, что установлены JDK 17, Go 1.26+, Android SDK 36, NDK `27.2.12479018` (`ANDROID_HOME` задан):

```bash
export VPN_OPERATOR_PUBKEY_HEX="<64_hex_из_sub_admin_init>"
export VPN_MANIFEST_MIRRORS="https://cdn1.example.com/manifest.json,https://cdn2.example.com/manifest.json"

./scripts/build-local.sh
```

Скрипт сначала соберёт `TMessagesProj_Modules/vpnbypass/libs/libxray.aar` (`arm64`, `arm`, `386`, `amd64`) с помощью `scripts/build-libxray.sh`, а затем выполнит `:TMessagesProj_AppHuawei:assembleAfatRelease`.

### 6.3. Через GitHub Actions (`.github/workflows/build-apk.yml`)

1. В настройках репозитория (**Settings → Secrets and variables → Actions**) добавьте:
   - Обязательные для прод-подписки: `VPN_OPERATOR_PUBKEY_HEX`, `VPN_MANIFEST_MIRRORS`.
   - Для прод-подписи и пушей (опционально — без них сборка использует fallback):
     `RELEASE_KEYSTORE_B64` (`base64 -w0 TMessagesProj/config/release.keystore`), `RELEASE_STORE_PASSWORD`, `RELEASE_KEY_ALIAS`, `RELEASE_KEY_PASSWORD`, `GOOGLE_SERVICES_JSON_B64`, `AGCONNECT_SERVICES_JSON_B64`, `TELEGRAM_APP_ID`, `TELEGRAM_APP_HASH`.
2. Запустите workflow **Build Unified VPN-Bypass APK** вручную (`workflow_dispatch`) или пушем в ветку `feat/vpn-subscription-bypass` / тегом `v*`.
3. Workflow сначала запускает `python3 tools/verify_project_integrity.py` (Java + Python + C++ ASan/UBSan тесты, изоляцию от upstream и проверки безопасности), а затем собирает и загружает артефакт `telegram-vpnbypass-afat-release-apk`.

---

## 7. Обновление клиента на новые версии официального `DrKLO/Telegram`

Все изменения VPN-подсистемы изолированы в `TMessagesProj_Modules/vpnbypass/`, нативных файлах `VpnSocks5*`, `tools/`, `scripts/`, `docs/`, `.github/` и 17 минимальных точках интеграции в upstream.

Для обновления до актуального `DrKLO/Telegram`:

```bash
./scripts/update-upstream.sh
```

Скрипт автоматически:
1. Проверит чистоту рабочего дерева git.
2. Добавит remote `upstream` (`https://github.com/DrKLO/Telegram.git`), если он ещё не настроен, и скачает `upstream/master` (корректно обрабатывая в том числе shallow-клоны).
3. Выполнит `git rebase upstream/master`.
4. Обновит сабмодули (`git submodule sync --recursive && git submodule update --init --recursive`).
5. Запустит полный аудит `python3 tools/verify_project_integrity.py` (все тесты и статические проверки безопасности).

При возникновении конфликта rebase в одном из 17 файлов-хуков разрешите конфликт вручную, выполните `git rebase --continue`, и повторно проверьте проект командой:

```bash
python3 tools/verify_project_integrity.py
```
