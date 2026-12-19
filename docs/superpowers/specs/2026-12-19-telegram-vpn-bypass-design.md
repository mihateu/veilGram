# Архитектура и дизайн-документ: Telegram для Android со встроенным обходом блокировок по подписке (`:vpnbypass`)

- **Дата:** 2026-12-19
- **Базовый апстрим:** `DrKLO/Telegram` (`master`, гибридный таргет `TMessagesProj_AppHuawei` для GMS + Huawei)
- **Статус:** Готов к утверждению заказчиком (прошёл Builder Check)
- **Распределение ролей:**
  - **Carbon (Архитектор / Контролёр):** архитектура, планирование, аудит безопасности, код-ревью и приёмка.
  - **Helium (`flash` субагенты):** написание всего продуктового кода (Java/Kotlin, Go JNI/gomobile обёртка, C++ VoIP адаптер, Python CLI `sub-admin`, Gradle/Docker/CI скрипты и автотесты).

---

## 1. Назначение и контекст (Intent & Why)

Необходимо создать приватный (непубличный) клиент Telegram для Android на базе официального репозитория `DrKLO/Telegram`, предназначенный для закрытого круга клиентов оператора. Клиент должен обеспечивать **полноценную работу всего функционала Telegram в условиях жёстких блокировок и DPI/ТСПУ** без использования системного Android `VpnService` (приложение работает как обычный мессенджер со встроенным транспортом и не конфликтует с другими VPN на телефоне).

Ключевые бизнес- и пользовательские требования:
1. **Вход по подписке для конкретных людей:** доступ выдаётся только авторизованным клиентам; подписка и параметры серверов защищены от выгрузки, пересылки и публичной утечки.
2. **Удалённая ротация URL подписок:** оператор может централизованно менять домены/URL подписок (при блокировке домена панели), точечно обновлять URL конкретному клиенту или отзывать доступ без перевыпуска APK и без раскрытия новых доменов посторонним.
3. **Умный выбор ноды с учётом российских серверов:** выбор сервера из подписки по минимальному пингу **с обязательной проверкой реального MTProto-соединения до серверов Telegram**, чтобы автоматически отбрасывать российские серверы с низким пингом до пользователя, на которых сам Telegram заблокирован.
4. **100% функционала Telegram:** чаты, медиа, файлы, 1-на-1 аудио/видеозвонки, групповые звонки/видеоконференции, Telegram Mini Apps / WebView, пуш-уведомления и входящие звонки в спящем режиме как на **GMS**, так и на **Huawei (HMS / без GMS)** устройствах.
5. **Быстрые обновления клиента:** максимальная изоляция доработок от кода `DrKLO/Telegram` и нулевое вмешательство в git-сабмодули (`tgcalls`, `webrtc`, `td`, `ffmpeg`), чтобы обновление на свежий релиз Telegram занимало минимум времени.
6. **Энергоэффективность и безопасность:** отсутствие жора батареи в фоне и защита от локального перехвата туннеля, MITM, подмены манифеста, SSRF и инъекций конфигурации.

---

## 2. Цели, не-цели и анти-цели

### Цели (Goals)
- Поддержка протоколов в подписке:
  - **`VLESS`** с транспортами `tcp` (`raw`), `grpc`, `ws` (WebSocket), `xhttp` (`splithttp`), `httpupgrade` и защитой `tls`, `reality` (`xtls-rprx-vision`, uTLS fingerprints `chrome`/`firefox`/`safari`/`ios`/`android`).
  - **`Hysteria2`** (`hysteria2://`, `hy2://`) поверх QUIC с поддержкой `salamander` obfs, `upmbps`/`downmbps` и port-hopping (`mport`).
  - Универсальная поддержка дополнительных протоколов `Xray-core`: **`Trojan`**, **`Shadowsocks` (классический + SS-2022)**, **`VMess` (AEAD)**, **`WireGuard`**.
- Поддержка форматов доставки подписки: Base64 список URI, обычный список URI, Clash/Mihomo YAML (`proxies:`), JSON массив outbounds, а также защищённый клиентский ключ-приглашение `tgvpn://v1/...`.
- Двухфазный выбор лучшего сервера (быстрый фильтр RTT + реальный MTProto handshake до DC Telegram).
- Внутреннее проксирование всех сетевых контуров приложения (`tgnet`, `tgcalls` 1-on-1 и Group Calls UDP+TCP, встроенные `WebView` / Mini Apps) без `VpnService`.
- Криптографически подписанный (`Ed25519`) и поклиентски зашифрованный (`AES-256-GCM`) удалённый манифест обновления подписок + оффлайн-утилита администратора `tools/sub-admin`.
- Спящий режим с 0% расхода прокси-ядра на GMS-устройствах (пробуждение по FCM-пушу) и автоматический энергосберегающий фоновый режим на Huawei без GMS.

### Не-цели (Non-Goals)
- Публикация в Google Play или Huawei AppGallery (приложение распространяется напрямую через APK).
- Проксирование трафика других приложений на устройстве.
- Предоставление пользователю возможности экспортировать, копировать или шарить параметры отдельных прокси-нод из подписки.

### Анти-цели (Anti-Goals — что считается провалом, даже если «работает»)
- Открытый (без пароля) локальный SOCKS5/HTTP порт на `127.0.0.1`, к которому может подключиться любое другое установленное на телефоне приложение.
- Публикация новых URL подписок или доменов VPN-панели в открытом виде в публичном манифесте (на GitHub/Cloudflare/CDN), откуда их может скачать посторонний.
- Передача сырого внешнего Clash YAML / Xray JSON из подписки напрямую в движок `Xray-core` (риск Config Injection, открытия внешних портов и SSRF в локальную сеть клиента).
- Выбор российского сервера из подписки только потому, что у него пинг 5 мс или открывается `google.com/generate_204`, при недоступных DC Telegram.
- Патчи внутри git-сабмодулей `TMessagesProj/jni/tgcalls` или `TMessagesProj/jni/voip/webrtc`, ломающие простое обновление апстрима.
- Постоянно работающий в фоне Go-рантайм при выключенном экране и отсутствии звонков/загрузок на тех устройствах, где успешно зарегистрированы и работают облачные пуши (FCM / HMS).

---

## 3. Технические ограничения и решения архитектора (Constraints & Carbon's Calls)

1. **Базовый модуль приложения (решение Carbon):** за основу берётся официальный `DrKLO/Telegram` с основным сборочным таргетом на базе `TMessagesProj_AppHuawei` (`HuaweiApplicationLoader`), так как он **уже объединяет GMS (FCM) и Huawei (HMS)** в едином APK.
2. **Параллельная установка (`applicationId`, решение Carbon):** используем отдельный настраиваемый `APP_PACKAGE` (по умолчанию `org.telegram.messenger.plus`, переопределяется в `gradle.properties`), чтобы клиенты могли устанавливать приложение **рядом** со штатным Telegram без конфликта подписей APK.
3. **Реальность пушей на GMS и Huawei и единый Fallback (решение Carbon, уточнено на Builder Check):**
   - На **GMS**: при наличии рабочего `google-services.json` под выбранный `APP_PACKAGE` (и запросе multi-sender FCM токена для `760348033671` / привязке к `APP_ID`) штатно работают FCM-пуши (`PUSH_TYPE_FIREBASE = 2`).
   - На **Huawei без GMS**: `HuaweiPushListenerProvider` запрашивает токен для `HUAWEI_APP_ID = 101184875`. HMS Core проверяет связку `package_name` + SHA-256 сертификата подписи APK и на кастомной подписи возвращает `ApiException` (`SharedConfig.pushStringStatus = "__HUAWEI_FAILED__"`), а `my.telegram.org` не позволяет привязать сторонний аккаунт Huawei AppGallery.
   - **Единое правило отказоустойчивости пушей (и для Huawei, и для GMS):** если регистрация пушей завершилась ошибкой (`__HUAWEI_FAILED__` или `__FIREBASE_FAILED__`, отсутствие `google-services.json`, либо недоступность `mtalk.google.com` в сети оператора), клиент **на любом устройстве (Huawei или GMS)** автоматически включает режим `AdaptiveKeepAlive` (встроенный `NotificationsService` поверх одного экономичного MTProto-соединения через прокси) и однократно предлагает отключить агрессивное убийство фона (Huawei PowerGenie / Android Battery Optimization). Если же FCM/HMS зарегистрирован успешно (`registeredForPush == true`), включается режим глубокого сна `0%` с пробуждением по пушу.
4. **Реальность звонков `tgcalls` в `DrKLO/Telegram` (критическая находка по исходникам):**
   - В актуальном `DrKLO/Telegram` (`VoIPService.java:3772`) в `Instance.makeInstance(...)` передаётся `null` вместо `Instance.Proxy`.
   - Более того, в актуальном сабмодуле `tgcalls` (`acbf59f0`, `v2/NativeNetworkingImpl.cpp` и `group/GroupNetworkManager.cpp`) WebRTC `m159` создаёт сокеты через `StaticThreads::getThreads()->getNetworkThread()->socketserver()`, а старый `_portAllocator->set_proxy(...)` удалён и для групповых звонков не вызывался вовсе.
   - **Решение Carbon:** не трогая сабмодули `tgcalls` и `webrtc`, в нашем C++ слое `TMessagesProj/jni/voip/` оборачиваем `webrtc::SocketServer` сетевого потока `StaticThreads` в декоратор **`Socks5ProxySocketServer`**, который прозрачно туннелирует все TCP (`SOCKS5 CONNECT`) и UDP (`SOCKS5 UDP ASSOCIATE`, RFC 1928) сокеты звонков через `127.0.0.1:<socks_port>` с одноразовым паролем, а при активном обходе принудительно выставляет `p2p_allowed = false` для звонка, чтобы исключить утечку реального IP и гарантировать работу как 1-на-1, так и групповых звонков/конференций через рефлекторы Telegram.
5. **Сборочный конвейер (решение Carbon):** на текущей машине нет установленных Android SDK/NDK (~20 ГБ) и Go, но есть Java 17, Gradle, CMake и Python 3. Для максимальной скорости и воспроизводимости создаём:
   - Автономные JVM-тесты для всего модуля `:vpnbypass` и CLI `tools/sub-admin` (гоняются локально за секунды).
   - Воспроизводимый `Dockerfile.build` (на базе официального `Dockerfile` из `DrKLO/Telegram` + Go `1.24+` и `gomobile` для сборки `libxray.aar`) + GitHub Actions workflow (`.github/workflows/build-apk.yml`) + скрипт локальной сборки `scripts/build-local.sh` и скрипт обновления апстрима `scripts/update-upstream.sh`.
6. **Политика Fail-Closed и поведение при отзыве/отсутствии подписки (решение Carbon, уточнено на Builder Check):**
   - **Пока переключатель «Обход по подписке» ВКЛЮЧЁН (`isBypassEnabled == true`):** действует строгий **Fail-Closed** для `tgnet`, `VoIP` и `WebView`. Если `Xray-core` ещё стартует, перезапускается при смене ноды или все ноды временно недоступны, `tgnet` смотрит в `127.0.0.1:9` (discard-порт, по аналогии со штатным `WebProxyTransport` в `ConnectionsManager.java:679`), `VpnSocks5SocketServer` не пропускает прямые сокеты и держит `p2p_allowed = false`, а `WebView` остаётся под `ProxyController`. Реальный IP клиента и трафик никогда не утекают напрямую мимо туннеля — Telegram просто показывает штатный статус «Соединение...» / «Обновление...».
   - **До ввода подписки, при ручном ВЫКЛЮЧЕНИИ тумблера обхода пользователем, а также при удалённом отзыве (`"status": "revoked"`):** при получении `"revoked"` приложение **немедленно стирает ключ подписки и все зашифрованные ноды из Android Keystore**, выключает тумблер обхода и показывает статус «Подписка отключена администратором». После этого приложение работает как обычный штатный Telegram (напрямую, например за границей или в незаблокированной сети, либо через вручную добавленные пользователем обычные MTProto/SOCKS5 прокси), не блокируя сам аккаунт пользователя, но полностью лишая его доступа к серверам оператора.

---

## 4. Рассмотренные подходы (Approaches)

| Подход | Суть | Компромиссы | Статус |
|---|---|---|---|
| **А. Модуль `:TMessagesProj_Modules:vpnbypass` + `Xray-core` (`libxray.aar`) + строгий синтезатор конфига** | Весь код обхода вынесен в изолированный Gradle-модуль; `Xray-core` поднимает защищённый паролем локальный `127.0.0.1` SOCKS5 (TCP + `UDP ASSOCIATE`) и on-demand HTTP-прокси для WebView; C++ декоратор `Socks5ProxySocketServer` в `jni/voip/` закрывает все типы звонков. | **Плюсы:** эталонная поддержка `VLESS XHTTP` + `REALITY` + `Hysteria2`, малый расход RAM (~15–22 МБ активный, 0 МБ во сне на GMS), 6–8 маленьких хуков в апстриме, полная защита от инъекций конфига.<br>**Минусы:** собственный парсер YAML/URI в Kotlin (даёт бонус к безопасности). | **Выбран** |
| **Б. Модуль `:vpnbypass` + ядро `Mihomo` (Clash.Meta)** | Та же модульная схема, но на Go-ядре `Mihomo`. | **Плюсы:** встроенный парсер Clash YAML и редкие протоколы (`TUIC v5`, `AnyTLS`).<br>**Минусы:** в 2 раза выше потребление RAM (~35–55 МБ), крупнее бинарник, реализация `XHTTP` отстаёт от апстрима Xray. | Отклонён |
| **В. Прямая C++ FFI-врезка в `tgnet` и сабмодуль `tgcalls` без `127.0.0.1`** | Переписывание сокетов внутри C++ `tgnet` и `tgcalls` на вызовы Go-библиотеки в памяти. | **Плюсы:** нет даже локального loopback-порта.<br>**Минусы:** тяжёлые конфликты при каждом обновлении `DrKLO/Telegram`, не покрывает Android `WebView` (Mini Apps). | Отклонён |

---

## 5. Детальная архитектура системы

### 5.1 Структура репозитория и карта модулей

```mermaid
flowchart TD
    subgraph App["TMessagesProj_AppHuawei (Unified GMS + HMS APK)"]
        UI["ProxyListActivity (Маскированный ввод ключа/URL + статус)"]
        TGNet["ConnectionsManager / C++ tgnet"]
        VoIP["VoIPService + jni/voip Socks5ProxySocketServer"]
        Web["BotWebView / ProxyController (On-Demand)"]
        Push["PushListenerController (FCM / HMS / Adaptive Fallback)"]
    end

    subgraph Module[":TMessagesProj_Modules:vpnbypass (98% нового кода)"]
        Ctrl["VpnBypassController (Фасад и State Machine)"]
        Remote["SignedManifestClient (Ed25519 + AES-256-GCM слоты + DoH)"]
        Sub["SubscriptionFetcher & StrictParser (URI / Base64 / YAML / JSON)"]
        Probe["TelegramNodeSelector (Фаза 1: RTT -> Фаза 2: MTProto DC Check)"]
        Synth["XrayConfigSynthesizer (Whitelist AST -> Hardened JSON)"]
        Power["PowerLifecycleManager (Screen/Call/Download/Network Observer)"]
        Vault["KeystoreVault (AES-256-GCM Android Keystore)"]
        Core["LibXrayBridge (JNI/gomobile Xray-core: VLESS/XHTTP/Hy2/...)"]
    end

    subgraph Admin["tools/sub-admin (Оффлайн CLI оператора)"]
        CLI["Генерация ключей Ed25519, выдача инвайтов tgvpn://, ротация доменов, отзыв клиентов"]
    end

    UI --> Ctrl
    Push --> Ctrl
    Ctrl --> Remote
    Ctrl --> Sub
    Ctrl --> Probe
    Ctrl --> Synth
    Ctrl --> Power
    Ctrl --> Vault
    Synth --> Core
    TGNet -- "SOCKS5 TCP (127.0.0.1:port + 256-bit RAM auth)" --> Core
    VoIP -- "SOCKS5 UDP ASSOCIATE & TCP (127.0.0.1:port + auth)" --> Core
    Web -- "HTTP Proxy-Auth (127.0.0.1:http_port, только пока открыт WebView)" --> Core
    CLI -. "Публикация подписанного и зашифрованного manifest.json на зеркала" .-> Remote
```

Размещение компонентов:
- `TMessagesProj_Modules/vpnbypass/` — изолированный Android Library модуль на Kotlin/Java.
- `TMessagesProj_Modules/vpnbypass/go-xray/` — компактная Go-обёртка над `github.com/xtls/xray-core` для компиляции через `gomobile bind` в `libxray.aar` (с `GOMEMLIMIT=24MiB`, отключёнными неиспользуемыми geo-базами для экономии RAM и размера APK).
- `tools/sub-admin/` — Python CLI-инструмент для оператора (управление клиентами, выпуск персональных ссылок/токенов, шифрование и `Ed25519`-подпись удалённого манифеста).
- `scripts/` — скрипты сборки `libxray.aar`, APK и автоматического ребейза на свежий `DrKLO/Telegram`.

### 5.2 Точки интеграции в `DrKLO/Telegram` (строгий лимит хуков)

Для беспроблемного обновления клиента изменения в исходниках Telegram сведены к **7 минимальным точкам**:

1. **`settings.gradle` и `TMessagesProj/build.gradle`**: подключение `:TMessagesProj_Modules:vpnbypass` и зависимости `androidx.webkit:webkit:1.12.1`.
2. **`ApplicationLoader.java` / `HuaweiApplicationLoader.java`**: вызов `VpnBypassController.init(this)` при старте процесса и хук автопереключения на адаптивный `NotificationsService`, если регистрация облачных пушей завершилась статусом `"__HUAWEI_FAILED__"` или `"__FIREBASE_FAILED__"`.
3. **`ConnectionsManager.java`**:
   - В конструкторе и в `setProxySettings(...)`: если `VpnBypassController.isBypassActive()`, в `native_setProxySettings(...)` передаются эфемерные параметры `127.0.0.1`, `socksPort`, `sessionUser`, `sessionPass` из RAM (без записи одноразового пароля в `mainconfig.xml`).
   - Экспорт вспомогательного метода `checkCandidateSocksProxy(port, user, pass, callback)` поверх штатного `native_checkProxy(...)` для проверки реального MTProto-пинга через кандидатов.
4. **`TMessagesProj/jni/voip/org_telegram_messenger_voip_Instance.cpp` + `VoIPService.java` + `Instance.java`**:
   - Новый самодостаточный C++ файл `TMessagesProj/jni/voip/VpnSocks5SocketServer.{h,cpp}` (подключённый в `TMessagesProj/jni/CMakeLists.txt`), декорирующий `StaticThreads::getThreads()->getNetworkThread()->socketserver()`. При активном обходе все `SOCK_DGRAM` сокеты WebRTC инкапсулируются в SOCKS5 `UDP ASSOCIATE`, а `SOCK_STREAM` — в SOCKS5 `CONNECT` с авторизацией на `127.0.0.1:<socksPort>`.
   - В `VoIPService.java`: перед стартом любого 1-на-1 или группового звонка вызывается `VpnBypassController.acquireActiveCallLock()` (гарантирует, что ядро разбужено и не уснёт во время разговора) и при активном обходе форсируется `p2p_allowed = false` (защита от утечки реального IP и обход блокировки P2P/STUN).
   - В `Instance.java`: маскирование пароля в `Instance.Proxy.toString()`.
5. **`PushListenerController.java`**:
   - В начале `processRemoteMessage(...)` (до запуска `ConnectionsManager` по входящему FCM/HMS пушу): синхронный вызов `VpnBypassController.ensureReadyForPush(1500)` — поднимает `Xray-core` на закэшированной лучшей ноде за ~50–100 мс, чтобы сообщение или входящий звонок сразу загрузились через обход.
6. **Контейнер WebView / Mini Apps (`BotWebViewContainer.java` / `ArticleViewer.java`)**:
   - При открытии встроенного WebView вызывается `VpnBypassController.acquireWebViewProxy()`, который включает локальный HTTP-inbound `Xray-core` и регистрирует `ProxyController.getInstance().setProxyOverride(...)` на `127.0.0.1:<httpPort>`, а в `WebViewClient.onReceivedHttpAuthRequest` для `127.0.0.1` прозрачно передаёт одноразовые `sessionUser`/`sessionPass`. При закрытии последнего WebView HTTP-inbound гасится.
7. **`ProxyListActivity.java`**:
   - Компактный блок управления подпиской вверху экрана настроек прокси (переключатель обхода, кнопка вставки/замены ключа подписки с маскированием, текущий пинг до Telegram и кнопка обновления/перевыбора ноды).

---

### 5.3 Криптография доступа и удалённого обновления подписок (Только для своих клиентов)

Чтобы подписка доставалась **строго определённым людям**, а оператор мог менять URL подписок удалённо даже через публичные статические зеркала (GitHub Raw, Cloudflare Pages, S3, любой CDN) без собственного бэкенда и без риска утечки:

#### Формат активации у клиента
В одно поле ввода в Telegram клиент может вставить либо:
1. **Персональный ключ-приглашение (`tgvpn://v1/<base64url>`)**, сгенерированный оператором в `tools/sub-admin issue --client "ivan" --sub-url "https://..."`. Внутри бинарного/JSON пейлоада содержится:
   - `k` — индивидуальный 256-битный мастер-ключ клиента (`client_secret`);
   - `u` — стартовый URL подписки клиента;
   - `m` — список резервных URL зеркал удалённого манифеста (дополняет список зеркал, вшитый в APK).
2. **Обычный персональный URL подписки (`https://panel.example.com/sub/<personal_token>` или `https://.../api/v1/client/subscribe?token=...`)** — на случай, если оператор выдал прямую ссылку из любой панели (Marzban / Remnawave / PasarGuard / Hiddify / V2Board / 3x-ui).
   - **Строгое каноническое правило деривации `client_secret` (одинаковое в Android и `tools/sub-admin`):**
     1. Входной URL очищается от пробелов по краям и `#fragment`-части.
     2. Из URL выделяется точная строка `canonical_path_and_query = raw_path + ("?" + raw_query, если query не пуст)` с сохранением регистра символов; единственный завершающий слэш `/` у `raw_path` длиной > 1 удаляется (например, для `https://Panel.Old.com:8443/sub/AbCd_123/?flag=xray#MyVPN` каноническая строка равна `/sub/AbCd_123?flag=xray`).
     3. Вычисляется `client_secret = HKDF-SHA256(ikm = UTF8(canonical_path_and_query), salt = APK_EMBEDDED_SALT, info = "tgvpn-legacy-url-v1", len = 32)`.
     - Благодаря этому правило не зависит от формата конкретной VPN-панели и от смены домена/порта, а Android-клиент и `tools/sub-admin` гарантированно получают идентичные `slot_id` и `slot_key` (покрывается общими тестовыми векторами).

После активации введённая строка **немедленно шифруется в Android Keystore**, очищается из буфера обмена (опционально) и в UI отображается только в маскированном виде (`Активна • ID #a4f9c2`), без кнопок копирования или экспорта нод.

#### Устройство удалённого манифеста (`manifest.json`)
- В APK жёстко вшит **32-байтный публичный ключ `Ed25519`** оператора (`OPERATOR_ED25519_PUBKEY`) и базовый список URL зеркал манифеста. Приватный ключ `Ed25519` хранится только оффлайн у оператора.
- Для каждого авторизованного клиента `i` с секретом `K_i` вычисляются:
  - `slot_id = Hex(HMAC-SHA256(K_i, "tgvpn-slot-id-v1"))[0..16]` (64-битный обезличенный тег слота);
  - `slot_key = HKDF-SHA256(K_i, salt = manifest_salt, info = "tgvpn-slot-enc-v1", len = 32)`.
- Структура `manifest.json`:
  ```json
  {
    "v": 15,
    "iat": 1797700000,
    "exp": 1829236000,
    "salt": "<base64_16b>",
    "mirrors": ["<encrypted_or_public_bootstrap_mirrors>"],
    "slots": {
      "a4f9c2019b8e7712": "<base64(nonce_12b || AES-256-GCM(slot_key, aad='v15|a4f9c2019b8e7712', plaintext_json))>",
      "7c31d08f4412aa09": "<base64(...)>"
    },
    "sig": "<base64_ed25519_signature_over_canonical_payload>"
  }
  ```
- Внутри расшифрованного `plaintext_json` конкретного слота лежит:
  ```json
  {
    "status": "active",
    "sub_urls": [
      "https://new-domain-1.example.org/sub/個人Token",
      "https://backup-domain-2.example.net/sub/個人Token"
    ],
    "mirrors": ["https://mirror-next.pages.dev/manifest.json"],
    "refresh_sec": 21600
  }
  ```
- **Что это даёт по безопасности и удобству:**
  1. **Нулевая утечка миру:** в `manifest.json` на GitHub/Cloudflare нет **ни одного домена VPN-панели и ни одной ссылки подписки в открытом виде** — только случайные хеши слотов и `AES-256-GCM` шифротексты. Даже декомпилировав APK и скачав `manifest.json`, посторонний не получит ни одной подписки.
  2. **Массовая смена домена одной командой:** оператор запускает `sub-admin rotate-domain --from old.com --to new.org`, утилита перешифровывает слоты всех активных клиентов из локальной базы оператора, подписывает `Ed25519` (увеличивая `v + 1`) и выгружает `manifest.json`.
  3. **Индивидуальная замена URL и мгновенный отзыв (`revoke`):** оператор может поменять подписку одному клиенту или выставить `"status": "revoked"` — при следующей проверке клиентское приложение сотрёт закэшированные ноды из Keystore и отключит обход.
  4. **Защита от MITM и Rollback-атак:** клиент проверяет подпись `Ed25519` по каноническому представлению полей, проверяет `exp > now` и `v >= last_seen_version` (хранится в защищённом хранилище). Старый перехваченный манифест откатить нельзя.
  5. **Устойчивость к блокировке самого манифеста:** обновление манифеста и самой подписки сначала идёт **через уже работающий прокси-туннель `Xray-core`**; если все закэшированные ноды мертвы — идёт напрямую с перебором всех зеркал и резолвом доменов через **DNS-over-HTTPS (DoH)** по IP (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`) в обход DNS-спуфинга провайдера.

---

### 5.4 Парсер подписок и строгий синтезатор конфигурации `Xray-core`

Внешние данные из URL подписки считаются **недоверенным вводом (untrusted input)**.

1. **Поддерживаемые форматы подписок:**
   - Base64 (standard и URL-safe, с padding и без) список ссылок;
   - Текстовый список URI (`vless://`, `hysteria2://`, `hy2://`, `trojan://`, `ss://`, `vmess://`, `wireguard://`);
   - Clash / Mihomo YAML (безопасный потоковый разбор только секции `proxies:` с лимитом размера ответа ≤ 2 МБ и защитой от YAML billion-laughs / anchor bombs);
   - JSON с массивом `outbounds` (формат Xray).
2. **Валидация и фильтрация безопасности (`OutboundNodeValidator`):**
   - Блокировка любых нод с `allowInsecure=true` / `skip-cert-verify=true` (защита от TLS MITM).
   - Блокировка нод, где адрес сервера является `localhost`, `127.0.0.0/8`, `::1`, link-local или приватной подсетью RFC1918/RFC4193 (защита от SSRF).
   - Строгая типизация всех полей транспорта (`tcp`, `grpc`, `ws`, `xhttp` с режимами `auto`/`packet-up`/`stream-up`/`stream-one` и белым списком параметров `xmux`, `reality` с проверкой формата `pbk`/`sid`, `hysteria2` с `salamander` и `up`/`down` лимитами).
3. **Генерация изолированного конфига `Xray-core` (`XrayConfigSynthesizer`):**
   - `log`: `loglevel = "none"`, `access = "none"` (исключает утечку доменов/ключей в stdout/logcat).
   - `inbounds`:
     - `socks-in`: `127.0.0.1:<random_ephemeral_port>`, `auth = "password"`, `accounts = [{user: sessionUser, pass: sessionPass}]`, **`udp = true`**, `ip = "127.0.0.1"`.
     - `http-in` (включается только по требованию для WebView): `127.0.0.1:<random_http_port>`, `accounts = [{user: sessionUser, pass: sessionPass}]`.
   - `routing`: жёсткое правило №1 — любые запросы на приватные/локальные IP (`geoip:private` / явный список CIDR `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `100.64.0.0/10`, `::1/128`, `fc00::/7`, `fe80::/10`) отправляются в `blackhole` outbound (100% защита от SSRF через WebView или редиректы). Всё остальное идёт в выбранный `proxy-out`.

---

### 5.5 Двухфазный выбор сервера и фильтрация российских нод

```mermaid
sequenceDiagram
    participant C as VpnBypassController
    participant P1 as Фаза 1: Fast RTT Pre-Filter
    participant X as Тестовый multi-port Xray-core
    participant TG as ConnectionsManager.native_checkProxy (C++ tgnet)
    participant DC as Серверы Telegram (DC2 / DC4 MTProto)

    C->>C: При холодном старте сразу поднимает lastKnownGoodNode (< 80 мс)
    C->>P1: Параллельный TCP/QUIC замер до N нод подписки (лимит 8 потоков, таймаут 1.2 с)
    P1-->>C: Отсеяны мёртвые ноды и ноды из кэша RU-блокировки текущей сети; выбраны Топ-6 по RTT
    C->>X: Поднимает один временный инстанс Xray с 6 локальными портами (127.0.0.1:p1..p6)
    par Реальная проверка Telegram через каждый туннель (таймаут 2.5 с)
        C->>TG: native_checkProxy(127.0.0.1:p_i, auth)
        TG->>X: SOCKS5 CONNECT -> Нода-кандидат i
        X->>DC: Настоящий MTProto Obfuscated2 запрос к DC Telegram
        DC-->>TG: Криптографический ответ MTProto (или обрыв на РФ-сервере)
    end
    TG-->>C: Точный MTProto-пинг (мс) или -1 (заблокировано на этой ноде)
    C->>C: Отбрасывает ноды с -1 (помечает как blocked_for_tg на TTL 6 ч), выбирает min(mtproto_ping)
    C->>C: Бесшовно переключает основной инстанс при выигрыше > 25% (и > 40 мс) или при отказе текущей ноды
```

Почему это гарантированно отсекает российские серверы и не сажает батарею:
- Российский сервер из подписки имеет пинг ~5–15 мс на Фазе 1, поэтому попадает в Топ-6, но на **Фазе 2** через его туннель выполняется **настоящий MTProto-рукопожатие `tgnet` (`native_checkProxy`) к боевым IP дата-центров Telegram**. Если на выходном сервере в РФ Telegram заблокирован или режется ТСПУ, `native_checkProxy` вернёт `-1` (таймаут/сброс), и нода попадёт в негативный кэш `blocked_for_tg` на 6 часов, чтобы не тратить батарею на её повторные проверки.
- Дополнительно проверяется работоспособность UDP relay (`UDP ASSOCIATE` echo/STUN к Telegram reflector порту или QUIC готовность): при равном с допуском 20 мс MTProto-пинге приоритет отдаётся ноде с рабочим UDP (идеально для звонков `tgcalls`). При недоступности UDP на выбранной ноде звонки автоматически откатываются на TCP-рефлектор Telegram через тот же SOCKS5-туннель.
- **Гистерезис переключения:** во время активного звонка (`VoIPService`) переключение ноды запрещено (кроме полного обрыва связи > 6 секунд), чтобы не рвать голос/видео.

---

### 5.6 Автономность, производительность и жизненный цикл

1. **Профиль памяти Go (`Xray-core`):**
   - В Go-обёртке выставляются `debug.SetMemoryLimit(24 * 1024 * 1024)` (`24 MiB`) и компактные буферы потоков, из сборки исключаются тяжёлые файлы `geosite.dat`/`geoip.dat` (локальные приватные CIDR задаются компактным списком прямо в конфиге). Экономия: ~25 МБ RAM и ~15 МБ размера APK.
2. **Жизненный цикл при рабочих облачных пушах (`registeredForPush == true` на FCM или HMS):**
   - Экран включён / приложение на переднем плане / идёт звонок / активна загрузка файла → `Xray-core` активен.
   - Приложение свёрнуто и экран выключен ≥ **60 секунд** (нет звонка и нет активных передач) → `PowerLifecycleManager` останавливает `Xray-core` и вызывает `debug.FreeOSMemory()`. Расход батареи в покое = **0%**.
   - Приходит облачный пуш о сообщении или входящем звонке → хук в `PushListenerController` за ~50–100 мс поднимает `Xray-core` на сохранённой лучшей ноде до коннекта `tgnet`.
3. **Жизненный цикл в режиме `AdaptiveKeepAlive` (Huawei без GMS с `__HUAWEI_FAILED__`, либо GMS с `__FIREBASE_FAILED__` / заблокированным FCM):**
   - Автоматически включается режим `AdaptiveKeepAlive`: `Xray-core` остаётся запущенным в ультра-экономном профиле (один открытый мультиплексированный коннект для фонового сокета `NotificationsService` с увеличенным интервалом keep-alive пингов Telegram и без фоновых переборов подписки при выключенном экране).
4. **Смена сети (Wi-Fi ↔ LTE):**
   - `ConnectivityManager.NetworkCallback` с debounce 1.5 секунды: при смене сети сначала за 800 мс проверяет жива ли текущая нода, и только при её отказе запускает двухфазный перевыбор.

---

### 5.7 Модель угроз и контроль безопасности (Security Checklist)

| Угроза | Механизм защиты в архитектуре |
|---|---|
| Другое приложение на телефоне сканирует `127.0.0.1` и ходит через наш VPN | Случайные порты на `127.0.0.1` + обязательная SOCKS5 и HTTP авторизация со случайными 256-битными `user`/`pass` (`SecureRandom` только в RAM на одну сессию); HTTP-порт WebView открыт только пока на экране открыт Mini App/WebView. |
| Утечка списка серверов / пересылка подписки клиентом третьим лицам | Активационный ключ/URL маскируется сразу после ввода; ноды хранятся в зашифрованном хранилище с ключом `AES-256-GCM` в аппаратном Android Keystore (неэкспортируемый ключ) и никогда не попадают в пользовательский `SharedConfig.proxyList` Telegram. Оператор может отозвать любого клиента через `manifest.json`. |
| Декомпиляция APK и чтение публичного `manifest.json` для кражи подписки | В APK вшит только публичный ключ `Ed25519`. Все URL подписок в `manifest.json` зашифрованы индивидуальными ключами слотов `AES-256-GCM(HKDF(client_secret))` — без выданного оператором персонального ключа клиента расшифровать ни один URL невозможно. |
| Подмена `manifest.json` при взломе CDN/зеркала или MITM | Обязательная проверка цифровой подписи `Ed25519` + защита от отката версии (`v >= stored_version`) + срок действия `exp`. |
| Вредоносный или взломанный сервер подписки присылает опасный конфиг (Config Injection / SSRF) | Никакой внешний JSON/YAML не передаётся в `Xray-core`: подписка парсится в строгую whitelist-структуру `OutboundNode`, `allowInsecure` запрещён, а синтезатор добавляет правило блокировки всех приватных/локальных IP (`blackhole`). |
| Утечка реального IP клиента при P2P-звонке в Telegram | При активном обходе для всех звонков в `VoIPService` принудительно отключается прямой P2P (`p2p_allowed = false`), весь медиа-трафик идёт через рефлекторы Telegram внутри SOCKS5 `UDP ASSOCIATE` / `CONNECT` туннеля. |
| Утечка токенов, UUID и паролей в логи Android (`Logcat` / `FileLog`) | Логи `Xray-core` отключены (`loglevel: none`), `Instance.Proxy.toString()` очищен от пароля, в модуле `:vpnbypass` работает `SafeLogger` с автоматическим редактированием URI, токенов, IP и ключей. |

---

## 6. Что остаётся на усмотрение исполнителя (Left to the Builder — Helium под контролем Carbon)

Следующие детали реализации не меняют продуктового поведения и решаются на этапе пошагового плана и кодирования субагентами Helium с обязательным ревью Carbon:
- Внутреннее разбиение пакетов внутри `org.telegram.vpnbypass.*` (при соблюдении публичного фасада `VpnBypassController` и отсутствия утечек деталей в `TMessagesProj`).
- Выбор конкретной легковесной библиотеки YAML для JVM-парсера секции `proxies:` (например, `snakeyaml-engine` с жёстким `LoadSettings` лимитом узлов и запретом кастомных тегов) и криптопримитивов `Ed25519` (стандартный JCA Android API / BouncyCastle из зависимостей проекта / Go `crypto/ed25519` внутри `libxray.aar`).
- Точная вёрстка ячеек блока подписки в `ProxyListActivity` с использованием штатных компонентов Telegram (`HeaderCell`, `TextCheckCell`, `TextSettingsCell`, `TextInfoPrivacyCell` и текущей палитры `Theme`), чтобы интерфейс выглядел на 100% нативно.
- Набор тестовых фикстур для модульных тестов (примеры URI `vless://` с `tcp`/`grpc`/`ws`/`xhttp`+`reality`, `hy2://` с `salamander`, Clash YAML, подписанных и повреждённых `manifest.json`).
