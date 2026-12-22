package org.telegram.vpnbypass;

import android.content.Context;
import android.os.Build;
import android.os.Looper;

import org.telegram.vpnbypass.core.crypto.ActivationCredential;
import org.telegram.vpnbypass.core.crypto.ManifestSecurityException;
import org.telegram.vpnbypass.core.crypto.SignedManifestVerifier;
import org.telegram.vpnbypass.core.lifecycle.BypassLifecycleStateMachine;
import org.telegram.vpnbypass.core.lifecycle.TunnelResiliencePolicy;
import org.telegram.vpnbypass.core.model.OutboundNode;
import org.telegram.vpnbypass.core.net.CensorshipResistantFetcher;
import org.telegram.vpnbypass.core.parser.OutboundNodeValidator;
import org.telegram.vpnbypass.core.parser.SubscriptionParser;
import org.telegram.vpnbypass.core.security.SessionCredentials;
import org.telegram.vpnbypass.core.selector.TwoStageNodeSelector;
import org.telegram.vpnbypass.core.util.SafeLogger;
import org.telegram.vpnbypass.core.xray.XrayConfigSynthesizer;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Central Android coordinator for the in-app VPN bypass subsystem.
 * Owns the encrypted vault, RAM-only {@link SessionCredentials}, lifecycle state machine,
 * censorship-resistant manifest/subscription fetcher, two-stage node selector, and Xray bridge.
 */
public final class VpnBypassController {

    private static final String TAG = "VpnBypassController";
    private static final String MAIN_INSTANCE_ID = "main";
    private static final String PROBE_INSTANCE_ID = "probe";
    private static final long GO_MEMORY_LIMIT_MIB = 24L;
    private static final long NETWORK_HANDOFF_DEBOUNCE_MS = 1500L;
    private static final int MANIFEST_FETCH_TIMEOUT_MS = 10_000;
    private static final int SUBSCRIPTION_FETCH_TIMEOUT_MS = 12_000;

    public interface MtprotoProbeCallback {
        void onResult(long rttMs);
    }

    public interface PlatformCallbacks {
        void log(String level, String tag, String redactedMessage, String redactedThrowableMessage);

        void applyRoutingDirective(BypassLifecycleStateMachine.RoutingDirective directive);

        void probeSocks5Mtproto(int port, String username, String password, MtprotoProbeCallback callback);

        void setNotificationsKeepaliveEnabled(boolean enabled);

        void onStatusChanged();

        boolean isNetworkOnline();

        String getNetworkKey();

        default int getTelegramConnectionState() {
            return 0;
        }

        default void nudgeTelegramReconnect() {
        }
    }

    public static final class UiSnapshot {
        public final boolean bypassEnabled;
        public final boolean hasCredential;
        public final String maskedId;
        public final BypassLifecycleStateMachine.State state;
        public final String activeNodeName;
        public final long activeRttMs;
        public final int cachedNodeCount;
        public final String lastError;
        public final boolean needsBatteryExemption;
        public final boolean busy;

        UiSnapshot(
                boolean bypassEnabled,
                boolean hasCredential,
                String maskedId,
                BypassLifecycleStateMachine.State state,
                String activeNodeName,
                long activeRttMs,
                int cachedNodeCount,
                String lastError,
                boolean needsBatteryExemption,
                boolean busy
        ) {
            this.bypassEnabled = bypassEnabled;
            this.hasCredential = hasCredential;
            this.maskedId = maskedId;
            this.state = state;
            this.activeNodeName = activeNodeName;
            this.activeRttMs = activeRttMs;
            this.cachedNodeCount = cachedNodeCount;
            this.lastError = lastError;
            this.needsBatteryExemption = needsBatteryExemption;
            this.busy = busy;
        }
    }

    private static final VpnBypassController INSTANCE = new VpnBypassController();

    public static VpnBypassController getInstance() {
        return INSTANCE;
    }

    private final Object stateLock = new Object();
    private final Object readyWaitLock = new Object();
    private final BypassLifecycleStateMachine stateMachine = new BypassLifecycleStateMachine();
    private final CensorshipResistantFetcher fetcher = new CensorshipResistantFetcher();
    private final ScheduledExecutorService timerExecutor = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "vpnbypass-timer");
        t.setDaemon(true);
        return t;
    });
    private final ExecutorService connectExecutor = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "vpnbypass-connect");
        t.setDaemon(true);
        return t;
    });

    private final AtomicInteger activeCalls = new AtomicInteger(0);
    private final AtomicInteger webViewRefCount = new AtomicInteger(0);
    private final AtomicLong generation = new AtomicLong(0L);
    private final AtomicInteger inFlightJobs = new AtomicInteger(0);
    private final AtomicBoolean maintenanceInFlight = new AtomicBoolean(false);

    private volatile Context appContext;
    private volatile PlatformCallbacks callbacks;
    private volatile AndroidKeystoreVault vault;
    private volatile AndroidKeystoreVault.VaultData vaultData = new AndroidKeystoreVault.VaultData();
    private volatile SessionCredentials activeSessionCredentials;
    private volatile boolean httpInboundActive;
    private volatile boolean initialized;
    private volatile boolean pushFailed;
    private volatile String lastError = "";
    private volatile Future<?> activeConnectFuture;
    private volatile ScheduledFuture<?> idleSleepFuture;
    private volatile ScheduledFuture<?> networkChangeFuture;
    private volatile ScheduledFuture<?> autoRefreshFuture;
    private volatile ScheduledFuture<?> watchdogFuture;
    private volatile ScheduledFuture<?> errorRecoveryFuture;
    private volatile long lastAutoRefreshAttemptMs = 0L;
    private volatile long lastEmergencyRefetchMs = 0L;
    private volatile long lastWatchdogFailoverMs = 0L;
    private volatile int consecutiveWatchdogChecks = 0;
    private volatile int consecutiveErrorRecoveryAttempts = 0;
    private volatile boolean pendingReselectAfterCall = false;

    private final TwoStageNodeSelector nodeSelector;

    private VpnBypassController() {
        this.nodeSelector = new TwoStageNodeSelector(
                this::measurePhase1RttMs,
                this::verifyCandidatesWithXray
        );
    }

    public void init(Context context, PlatformCallbacks platformCallbacks) {
        if (context == null || platformCallbacks == null) {
            throw new IllegalArgumentException("context and platformCallbacks must not be null");
        }
        synchronized (stateLock) {
            if (initialized) {
                return;
            }
            this.appContext = context.getApplicationContext();
            this.callbacks = platformCallbacks;
            SafeLogger.setSink((level, tag, message, throwable) -> {
                String safeErr = throwable != null ? SafeLogger.redactThrowable(throwable) : null;
                platformCallbacks.log(level, tag, message, safeErr);
            });

            this.vault = new AndroidKeystoreVault(this.appContext);
            this.vaultData = this.vault.load();
            LibXrayBridge.initRuntime(GO_MEMORY_LIMIT_MIB);
            this.initialized = true;

            if (this.vaultData.bypassEnabled) {
                stateMachine.onEnableChanged(true, System.currentTimeMillis());
                applyCurrentRoutingLocked();
                scheduleConnectAsync(false);
            }
        }
        notifyUiChanged();
    }

    public boolean isBypassEnabled() {
        return stateMachine.isEnabled();
    }

    public BypassLifecycleStateMachine.RoutingDirective getCurrentRoutingDirective() {
        return stateMachine.getRoutingDirective();
    }

    public boolean shouldRunNotificationsKeepalive() {
        return stateMachine.shouldRunNotificationsService();
    }

    public void setBypassEnabled(boolean enabled) {
        long nowMs = System.currentTimeMillis();
        synchronized (stateLock) {
            if (!initialized) {
                return;
            }
            if (enabled && !vaultData.hasCredential()) {
                lastError = "Сначала добавьте ключ или URL подписки";
                notifyUiChanged();
                return;
            }
            generation.incrementAndGet();
            cancelActiveConnectLocked();
            lastError = "";
            vaultData.bypassEnabled = enabled;
            saveVaultQuietlyLocked();
            stateMachine.onEnableChanged(enabled, nowMs);

            if (!enabled) {
                cancelTimersLocked();
                pendingReselectAfterCall = false;
                consecutiveWatchdogChecks = 0;
                consecutiveErrorRecoveryAttempts = 0;
                stopXrayAndClearSessionLocked(false);
                applyCurrentRoutingLocked();
                updateNotificationsKeepaliveLocked();
                signalReadyWaiters();
            } else {
                applyCurrentRoutingLocked();
                scheduleIdleSleepIfNeededLocked();
                scheduleConnectAsync(false);
            }
        }
        notifyUiChanged();
    }

    public void setSubscriptionInput(String rawInput) {
        ActivationCredential parsed = ActivationCredential.parse(rawInput);
        synchronized (stateLock) {
            if (!initialized) {
                throw new IllegalStateException("VpnBypassController is not initialized");
            }
            generation.incrementAndGet();
            cancelActiveConnectLocked();
            lastError = "";

            AndroidKeystoreVault.VaultData updated = new AndroidKeystoreVault.VaultData();
            updated.bypassEnabled = vaultData.bypassEnabled;
            updated.clientSecret = parsed.getClientSecret();
            updated.maskedId = parsed.getMaskedDisplayId();
            updated.initialSubUrls = new ArrayList<>(parsed.getInitialSubUrls());
            updated.activeSubUrls = new ArrayList<>(parsed.getInitialSubUrls());
            updated.bootstrapMirrors = new ArrayList<>(parsed.getBootstrapMirrors());
            updated.cachedMirrors = Collections.emptyList();
            updated.lastSeenManifestVersion = 0L;
            updated.lastManifestRefreshEpochSec = 0L;
            updated.refreshIntervalSec = 21600;
            updated.selectedNodeId = "";
            updated.cachedNodes = Collections.emptyList();
            vaultData = updated;
            saveVaultQuietlyLocked();
            nodeSelector.clearNegativeCache();

            long nowMs = System.currentTimeMillis();
            if (stateMachine.getState() == BypassLifecycleStateMachine.State.REVOKED) {
                stateMachine.onEnableChanged(vaultData.bypassEnabled, nowMs);
            }
            if (vaultData.bypassEnabled) {
                stateMachine.onEnableChanged(false, nowMs);
                stateMachine.onEnableChanged(true, nowMs);
                stopXrayAndClearSessionLocked(true);
                applyCurrentRoutingLocked();
                scheduleConnectAsync(true);
            } else {
                scheduleRefreshOnlyAsync();
            }
        }
        notifyUiChanged();
    }

    public void clearSubscription() {
        synchronized (stateLock) {
            if (!initialized) {
                return;
            }
            generation.incrementAndGet();
            cancelActiveConnectLocked();
            lastError = "";
            if (vault != null) {
                vault.wipeAll();
            }
            vaultData = new AndroidKeystoreVault.VaultData();
            nodeSelector.clearNegativeCache();
            stateMachine.onEnableChanged(false, System.currentTimeMillis());
            cancelTimersLocked();
            pendingReselectAfterCall = false;
            consecutiveWatchdogChecks = 0;
            consecutiveErrorRecoveryAttempts = 0;
            stopXrayAndClearSessionLocked(false);
            applyCurrentRoutingLocked();
            updateNotificationsKeepaliveLocked();
            signalReadyWaiters();
        }
        notifyUiChanged();
    }

    public void reselectBestNode() {
        synchronized (stateLock) {
            if (!initialized || !vaultData.hasCredential()) {
                return;
            }
            generation.incrementAndGet();
            cancelActiveConnectLocked();
            lastError = "";
            nodeSelector.clearNegativeCacheForNetwork(safeNetworkKey());
            if (stateMachine.isEnabled()) {
                stateMachine.onRetryRequested(System.currentTimeMillis());
                applyCurrentRoutingLocked();
                scheduleConnectAsync(true);
            }
        }
        notifyUiChanged();
    }

    public void refreshSubscriptionNow() {
        synchronized (stateLock) {
            if (!initialized || !vaultData.hasCredential()) {
                return;
            }
            generation.incrementAndGet();
            cancelActiveConnectLocked();
            lastError = "";
            if (stateMachine.isEnabled()) {
                stateMachine.onRetryRequested(System.currentTimeMillis());
                applyCurrentRoutingLocked();
                scheduleRefreshAndReconnectAsync();
            } else {
                scheduleRefreshOnlyAsync();
            }
        }
        notifyUiChanged();
    }

    public UiSnapshot getUiSnapshot() {
        BypassLifecycleStateMachine.State state = stateMachine.getState();
        OutboundNode activeNode = stateMachine.getActiveNode();
        long rtt = stateMachine.getActiveRttMs();
        AndroidKeystoreVault.VaultData data = vaultData;
        Context ctx = appContext;
        boolean needsExemption = HuaweiPowerGenieHelper.needsBatteryExemption(ctx, pushFailed);
        return new UiSnapshot(
                stateMachine.isEnabled(),
                data.hasCredential(),
                data.maskedId != null ? data.maskedId : "",
                state,
                activeNode != null ? activeNode.getDisplayName() : "",
                rtt,
                data.cachedNodes != null ? data.cachedNodes.size() : 0,
                lastError != null ? lastError : "",
                needsExemption,
                inFlightJobs.get() > 0
        );
    }

    public void onAppVisibilityChanged(boolean foreground, boolean screenOn) {
        long nowMs = System.currentTimeMillis();
        boolean needsWarmup = false;
        synchronized (stateLock) {
            if (!initialized) {
                return;
            }
            BypassLifecycleStateMachine.State before = stateMachine.getState();
            stateMachine.onAppVisibilityChanged(foreground, screenOn, nowMs);
            BypassLifecycleStateMachine.State after = stateMachine.getState();
            if (before != after && stateMachine.shouldRunXrayCore() && activeSessionCredentials == null) {
                needsWarmup = true;
            }
            updateNotificationsKeepaliveLocked();
            scheduleIdleSleepIfNeededLocked();
            if (stateMachine.shouldRunXrayCore() && activeSessionCredentials != null) {
                scheduleAutoRefreshIfNeededLocked();
                if (TunnelResiliencePolicy.isTelegramStateDegraded(getTelegramConnectionStateSafe())) {
                    scheduleWatchdogIfNeededLocked(false);
                }
            }
            if (stateMachine.shouldAttemptErrorRecovery()) {
                scheduleErrorRecoveryIfNeededLocked();
            }
            if (needsWarmup) {
                scheduleConnectAsync(false);
            }
        }
    }

    public void onNetworkChanged() {
        synchronized (stateLock) {
            if (!initialized || !stateMachine.isEnabled()) {
                return;
            }
            BypassLifecycleStateMachine.State state = stateMachine.getState();
            if (state == BypassLifecycleStateMachine.State.WARMING_UP
                    || state == BypassLifecycleStateMachine.State.ERROR_NO_TELEGRAM_NODES) {
                stateMachine.onRetryRequested(System.currentTimeMillis());
                cancelNetworkChangeTimerLocked();
                applyCurrentRoutingLocked();
                scheduleConnectAsync(false);
            } else if (state == BypassLifecycleStateMachine.State.ACTIVE_TUNNEL
                    || state == BypassLifecycleStateMachine.State.ACTIVE_KEEPALIVE) {
                cancelNetworkChangeTimerLocked();
                final long expectedGen = generation.get();
                networkChangeFuture = timerExecutor.schedule(() -> {
                    synchronized (stateLock) {
                        if (generation.get() != expectedGen
                                || !stateMachine.shouldRunXrayCore()
                                || activeCalls.get() > 0) {
                            return;
                        }
                    }
                    ensureTunnelActiveInternal(expectedGen, false, false, true);
                }, NETWORK_HANDOFF_DEBOUNCE_MS, TimeUnit.MILLISECONDS);
            }
        }
    }

    public void acquireCallLock() {
        int count = activeCalls.incrementAndGet();
        long nowMs = System.currentTimeMillis();
        boolean needsWarmup = false;
        synchronized (stateLock) {
            if (!initialized) {
                return;
            }
            stateMachine.onCallCountChanged(count, nowMs);
            cancelIdleSleepTimerLocked();
            if (stateMachine.shouldRunXrayCore() && activeSessionCredentials == null) {
                needsWarmup = true;
            }
            applyCurrentRoutingLocked();
            updateNotificationsKeepaliveLocked();
            if (needsWarmup) {
                scheduleConnectAsync(false);
            }
        }
    }

    public void releaseCallLock() {
        int count = activeCalls.updateAndGet(v -> v > 0 ? v - 1 : 0);
        long nowMs = System.currentTimeMillis();
        synchronized (stateLock) {
            if (!initialized) {
                return;
            }
            stateMachine.onCallCountChanged(count, nowMs);
            scheduleIdleSleepIfNeededLocked();
            if (count == 0 && pendingReselectAfterCall) {
                pendingReselectAfterCall = false;
                if (stateMachine.shouldRunXrayCore()) {
                    triggerSeamlessReselectLocked();
                }
            }
        }
    }

    public void onActiveTransfersChanged(int activeTransfers) {
        long nowMs = System.currentTimeMillis();
        boolean needsWarmup = false;
        synchronized (stateLock) {
            if (!initialized) {
                return;
            }
            stateMachine.onActiveTransfersChanged(activeTransfers, nowMs);
            if (stateMachine.shouldRunXrayCore() && activeSessionCredentials == null) {
                needsWarmup = true;
            }
            scheduleIdleSleepIfNeededLocked();
            if (needsWarmup) {
                scheduleConnectAsync(false);
            }
        }
    }

    public void onPushRegistrationStatus(boolean hasToken, String pushStringStatus) {
        long nowMs = System.currentTimeMillis();
        boolean failed = !hasToken
                || BypassLifecycleStateMachine.HUAWEI_PUSH_FAILED.equals(pushStringStatus)
                || BypassLifecycleStateMachine.FIREBASE_PUSH_FAILED.equals(pushStringStatus);
        pushFailed = failed;
        boolean needsWarmup = false;
        synchronized (stateLock) {
            if (!initialized) {
                return;
            }
            stateMachine.onPushStatusUpdated(hasToken, pushStringStatus, nowMs);
            if (stateMachine.shouldRunXrayCore() && activeSessionCredentials == null) {
                needsWarmup = true;
            }
            updateNotificationsKeepaliveLocked();
            scheduleIdleSleepIfNeededLocked();
            if (stateMachine.shouldAttemptErrorRecovery()) {
                scheduleErrorRecoveryIfNeededLocked();
            }
            if (needsWarmup) {
                scheduleConnectAsync(false);
            }
        }
        notifyUiChanged();
    }

    public void onTelegramConnectionStateChanged(int telegramConnectionState) {
        synchronized (stateLock) {
            if (!initialized || !stateMachine.isEnabled()) {
                return;
            }
            if (TunnelResiliencePolicy.isTelegramStateHealthy(telegramConnectionState)
                    || telegramConnectionState == TunnelResiliencePolicy.TG_STATE_WAITING_FOR_NETWORK) {
                consecutiveWatchdogChecks = 0;
                cancelWatchdogTimerLocked();
            } else if (TunnelResiliencePolicy.isTelegramStateDegraded(telegramConnectionState)) {
                scheduleWatchdogIfNeededLocked(false);
            }
        }
    }

    public void ensureReadyForPush(long timeoutMs) {
        long nowMs = System.currentTimeMillis();
        synchronized (stateLock) {
            if (!initialized || !stateMachine.isEnabled()) {
                return;
            }
            stateMachine.onPushWakeupReceived(nowMs);
            BypassLifecycleStateMachine.State state = stateMachine.getState();
            if (state == BypassLifecycleStateMachine.State.ACTIVE_TUNNEL
                    || state == BypassLifecycleStateMachine.State.ACTIVE_KEEPALIVE) {
                return;
            }
            applyCurrentRoutingLocked();
            scheduleConnectAsync(false);
        }
        if (Looper.myLooper() == Looper.getMainLooper()) {
            return;
        }
        long clampedTimeoutMs = Math.min(Math.max(timeoutMs, 100L), 5_000L);
        long deadlineMs = System.currentTimeMillis() + clampedTimeoutMs;
        synchronized (readyWaitLock) {
            while (true) {
                BypassLifecycleStateMachine.State state = stateMachine.getState();
                if (!stateMachine.isEnabled()
                        || state == BypassLifecycleStateMachine.State.ACTIVE_TUNNEL
                        || state == BypassLifecycleStateMachine.State.ACTIVE_KEEPALIVE
                        || state == BypassLifecycleStateMachine.State.ERROR_NO_TELEGRAM_NODES
                        || state == BypassLifecycleStateMachine.State.REVOKED) {
                    return;
                }
                long remaining = deadlineMs - System.currentTimeMillis();
                if (remaining <= 0L) {
                    return;
                }
                try {
                    readyWaitLock.wait(remaining);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                }
            }
        }
    }

    public void acquireWebViewProxy() {
        int refs = webViewRefCount.incrementAndGet();
        synchronized (stateLock) {
            if (!initialized || !stateMachine.isEnabled()) {
                return;
            }
            SessionCredentials creds = activeSessionCredentials;
            if (creds != null && creds.getHttpPort() > 0 && httpInboundActive) {
                WebViewProxyBridge.applyHttpProxy(appContext, creds);
            } else if (creds != null && refs == 1 && !httpInboundActive) {
                WebViewProxyBridge.applyFailClosed(appContext);
                long expectedGen = generation.get();
                connectExecutor.execute(() -> enableHttpInboundOnRunningTunnel(expectedGen));
            } else {
                WebViewProxyBridge.applyFailClosed(appContext);
            }
        }
    }

    public void releaseWebViewProxy() {
        int refs = webViewRefCount.updateAndGet(v -> v > 0 ? v - 1 : 0);
        if (refs == 0 && appContext != null) {
            WebViewProxyBridge.clearProxyOverride(appContext);
        }
    }

    public boolean handleWebViewHttpAuth(String host, WebViewProxyBridge.AuthProceedCallback proceed) {
        return handleWebViewHttpAuth(host, null, proceed);
    }

    public boolean handleWebViewHttpAuth(
            String host,
            String currentPageUrl,
            WebViewProxyBridge.AuthProceedCallback proceed
    ) {
        return WebViewProxyBridge.handleHttpAuth(host, currentPageUrl, activeSessionCredentials, proceed);
    }

    private void enableHttpInboundOnRunningTunnel(long expectedGen) {
        synchronized (stateLock) {
            if (generation.get() != expectedGen
                    || !stateMachine.isEnabled()
                    || activeSessionCredentials == null
                    || webViewRefCount.get() <= 0
                    || httpInboundActive) {
                return;
            }
            OutboundNode node = stateMachine.getActiveNode();
            SessionCredentials creds = activeSessionCredentials;
            if (node == null || creds.getHttpPort() <= 0) {
                return;
            }
            try {
                String configJson = XrayConfigSynthesizer.synthesizeOperationalConfig(node, creds, true);
                LibXrayBridge.startInstance(MAIN_INSTANCE_ID, configJson);
                httpInboundActive = true;
                WebViewProxyBridge.applyHttpProxy(appContext, creds);
            } catch (IOException | RuntimeException e) {
                SafeLogger.error(TAG, "Failed to enable WebView HTTP inbound", e);
            }
        }
    }

    private void scheduleConnectAsync(boolean forceReselect) {
        final long expectedGen = generation.get();
        activeConnectFuture = connectExecutor.submit(
                () -> ensureTunnelActiveInternal(expectedGen, forceReselect, false, false));
    }

    private void scheduleRefreshAndReconnectAsync() {
        final long expectedGen = generation.get();
        activeConnectFuture = connectExecutor.submit(
                () -> ensureTunnelActiveInternal(expectedGen, false, true, false));
    }

    private void scheduleRefreshOnlyAsync() {
        final long expectedGen = generation.get();
        activeConnectFuture = connectExecutor.submit(() -> {
            inFlightJobs.incrementAndGet();
            notifyUiChanged();
            try {
                if (generation.get() == expectedGen && !Thread.currentThread().isInterrupted()) {
                    refreshSubscriptionInternal(expectedGen, false);
                }
            } finally {
                inFlightJobs.decrementAndGet();
                notifyUiChanged();
            }
        });
    }

    private void cancelActiveConnectLocked() {
        Future<?> f = activeConnectFuture;
        if (f != null) {
            f.cancel(true);
            activeConnectFuture = null;
        }
    }

    private void ensureTunnelActiveInternal(
            long expectedGen,
            boolean forceReselect,
            boolean forceRefresh,
            boolean forceVerifyCurrent
    ) {
        if (generation.get() != expectedGen || !stateMachine.shouldRunXrayCore()) {
            return;
        }
        inFlightJobs.incrementAndGet();
        notifyUiChanged();
        try {
            AndroidKeystoreVault.VaultData dataSnapshot;
            synchronized (stateLock) {
                if (generation.get() != expectedGen || !stateMachine.shouldRunXrayCore()) {
                    return;
                }
                dataSnapshot = vaultData.copy();
            }
            if (!dataSnapshot.hasCredential()) {
                lastError = "Подписка не настроена";
                return;
            }

            if (!forceReselect && !forceRefresh
                    && activeSessionCredentials == null
                    && !dataSnapshot.cachedNodes.isEmpty()
                    && dataSnapshot.selectedNodeId != null
                    && !dataSnapshot.selectedNodeId.isEmpty()) {
                OutboundNode fastNode = findNodeById(dataSnapshot.cachedNodes, dataSnapshot.selectedNodeId);
                if (fastNode != null
                        && !nodeSelector.isBlockedForTelegram(safeNetworkKey(), fastNode.getId(), System.currentTimeMillis())) {
                    try {
                        activateOperationalTunnel(expectedGen, fastNode, 0L, false);
                    } catch (IOException | RuntimeException e) {
                        SafeLogger.warn(TAG, "Fast-start on lastKnownGoodNode failed; falling back to full selection");
                    }
                }
            }

            boolean refreshedThisRun = false;
            long nowSec = System.currentTimeMillis() / 1000L;
            boolean stale = dataSnapshot.lastManifestRefreshEpochSec <= 0L
                    || (nowSec - dataSnapshot.lastManifestRefreshEpochSec) >= Math.max(300, dataSnapshot.refreshIntervalSec);
            if (forceRefresh || dataSnapshot.cachedNodes.isEmpty() || stale) {
                refreshedThisRun = true;
                refreshSubscriptionInternal(expectedGen, false);
                synchronized (stateLock) {
                    if (generation.get() != expectedGen || !stateMachine.shouldRunXrayCore()) {
                        return;
                    }
                    dataSnapshot = vaultData.copy();
                }
            }

            if (dataSnapshot.cachedNodes.isEmpty()) {
                synchronized (stateLock) {
                    if (generation.get() == expectedGen) {
                        if (lastError == null || lastError.isEmpty()) {
                            lastError = "Нет доступных узлов в подписке";
                        }
                        stateMachine.onAllNodesFailedTelegramCheck();
                        stopXrayAndClearSessionLocked(true);
                        applyCurrentRoutingLocked();
                        updateNotificationsKeepaliveLocked();
                        scheduleErrorRecoveryIfNeededLocked();
                    }
                }
                signalReadyWaiters();
                return;
            }

            OutboundNode currentHint = forceReselect ? null : stateMachine.getActiveNode();
            long activeRtt = stateMachine.getActiveRttMs();
            Long currentRttHint = (forceReselect || forceVerifyCurrent || currentHint == null || activeRtt <= 0L)
                    ? null
                    : Long.valueOf(activeRtt);

            TwoStageNodeSelector.SelectionOutcome outcome = nodeSelector.selectBestNode(
                    dataSnapshot.cachedNodes,
                    safeNetworkKey(),
                    currentHint,
                    currentRttHint,
                    activeCalls.get() > 0,
                    System.currentTimeMillis()
            );

            if (outcome.selectedNode == null
                    && TunnelResiliencePolicy.shouldRefetchOnAllNodesFailed(
                            refreshedThisRun,
                            dataSnapshot.lastManifestRefreshEpochSec,
                            lastEmergencyRefetchMs,
                            System.currentTimeMillis())) {
                lastEmergencyRefetchMs = System.currentTimeMillis();
                refreshSubscriptionInternal(expectedGen, false);
                synchronized (stateLock) {
                    if (generation.get() != expectedGen || !stateMachine.shouldRunXrayCore()) {
                        return;
                    }
                    dataSnapshot = vaultData.copy();
                }
                if (!dataSnapshot.cachedNodes.isEmpty()) {
                    nodeSelector.clearNegativeCacheForNetwork(safeNetworkKey());
                    outcome = nodeSelector.selectBestNode(
                            dataSnapshot.cachedNodes,
                            safeNetworkKey(),
                            null,
                            null,
                            activeCalls.get() > 0,
                            System.currentTimeMillis()
                    );
                }
            }

            if (outcome.selectedNode == null) {
                synchronized (stateLock) {
                    if (generation.get() == expectedGen) {
                        lastError = "Все узлы заблокированы или недоступны для Telegram";
                        stateMachine.onAllNodesFailedTelegramCheck();
                        stopXrayAndClearSessionLocked(true);
                        applyCurrentRoutingLocked();
                        updateNotificationsKeepaliveLocked();
                        scheduleErrorRecoveryIfNeededLocked();
                    }
                }
                signalReadyWaiters();
                return;
            }

            if (generation.get() != expectedGen || !stateMachine.shouldRunXrayCore()) {
                return;
            }

            OutboundNode currentActive = stateMachine.getActiveNode();
            if (!forceReselect
                    && currentActive != null
                    && TunnelResiliencePolicy.isSameEffectiveNodeConfig(currentActive, outcome.selectedNode)
                    && activeSessionCredentials != null) {
                synchronized (stateLock) {
                    if (generation.get() == expectedGen && stateMachine.shouldRunXrayCore()) {
                        stateMachine.onTunnelReady(activeSessionCredentials, outcome.selectedNode, outcome.mtprotoRttMs);
                        lastError = "";
                        cancelErrorRecoveryTimerLocked();
                        consecutiveErrorRecoveryAttempts = 0;
                        applyCurrentRoutingLocked();
                        updateNotificationsKeepaliveLocked();
                        scheduleAutoRefreshIfNeededLocked();
                        if (TunnelResiliencePolicy.isTelegramStateDegraded(getTelegramConnectionStateSafe())) {
                            scheduleWatchdogIfNeededLocked(false);
                        }
                    }
                }
                signalReadyWaiters();
                return;
            }

            activateOperationalTunnel(expectedGen, outcome.selectedNode, outcome.mtprotoRttMs, true);
        } catch (IOException | RuntimeException e) {
            SafeLogger.error(TAG, "Tunnel activation failed", e);
            synchronized (stateLock) {
                if (generation.get() == expectedGen) {
                    lastError = "Не удалось запустить туннель: " + SafeLogger.redact(e.getMessage());
                    stateMachine.onAllNodesFailedTelegramCheck();
                    stopXrayAndClearSessionLocked(true);
                    applyCurrentRoutingLocked();
                    updateNotificationsKeepaliveLocked();
                    scheduleErrorRecoveryIfNeededLocked();
                }
            }
            signalReadyWaiters();
        } finally {
            inFlightJobs.decrementAndGet();
            notifyUiChanged();
        }
    }

    private boolean activateOperationalTunnel(
            long expectedGen,
            OutboundNode node,
            long mtprotoRttMs,
            boolean persistSelectedNode
    ) throws IOException {
        List<Integer> ports = allocateDistinctLoopbackPorts(2);
        SessionCredentials creds = SessionCredentials.generate(ports.get(0), ports.get(1));
        boolean enableHttp = webViewRefCount.get() > 0;
        String opConfig = XrayConfigSynthesizer.synthesizeOperationalConfig(node, creds, enableHttp);
        LibXrayBridge.startInstance(MAIN_INSTANCE_ID, opConfig);

        synchronized (stateLock) {
            if (generation.get() != expectedGen || !stateMachine.shouldRunXrayCore()) {
                LibXrayBridge.stopInstance(MAIN_INSTANCE_ID);
                return false;
            }
            activeSessionCredentials = creds;
            httpInboundActive = enableHttp;
            lastError = "";
            cancelErrorRecoveryTimerLocked();
            consecutiveErrorRecoveryAttempts = 0;
            stateMachine.onTunnelReady(creds, node, mtprotoRttMs);
            if (persistSelectedNode) {
                vaultData.selectedNodeId = node.getId();
                saveVaultQuietlyLocked();
            }
            applyCurrentRoutingLocked();
            if (webViewRefCount.get() > 0) {
                WebViewProxyBridge.applyHttpProxy(appContext, creds);
            }
            updateNotificationsKeepaliveLocked();
            scheduleIdleSleepIfNeededLocked();
            scheduleAutoRefreshIfNeededLocked();
            if (TunnelResiliencePolicy.isTelegramStateDegraded(getTelegramConnectionStateSafe())) {
                scheduleWatchdogIfNeededLocked(false);
            }
        }
        signalReadyWaiters();
        notifyUiChanged();
        return true;
    }

    private static OutboundNode findNodeById(List<OutboundNode> nodes, String nodeId) {
        for (int i = 0; i < nodes.size(); i++) {
            OutboundNode node = nodes.get(i);
            if (node != null && nodeId.equals(node.getId())) {
                return node;
            }
        }
        return null;
    }

    private boolean refreshSubscriptionInternal(long expectedGen, boolean silentOnTransientError) {
        AndroidKeystoreVault.VaultData dataSnapshot;
        synchronized (stateLock) {
            if (generation.get() != expectedGen) {
                return false;
            }
            dataSnapshot = vaultData.copy();
        }
        if (!dataSnapshot.hasCredential()) {
            return false;
        }

        List<String> mirrors = mergeUrls(
                dataSnapshot.cachedMirrors,
                dataSnapshot.bootstrapMirrors,
                VpnBypassBuildConfig.DEFAULT_MANIFEST_MIRRORS
        );

        SessionCredentials proxyCreds = activeSessionCredentials;
        boolean allowDirectFallback = !(silentOnTransientError && proxyCreds != null);

        boolean manifestSignatureRejected = false;
        if (!mirrors.isEmpty() && VpnBypassBuildConfig.hasConfiguredOperatorPubKey()) {
            try {
                byte[] manifestBytes = fetcher.fetchBytes(
                        mirrors,
                        proxyCreds,
                        MANIFEST_FETCH_TIMEOUT_MS,
                        CensorshipResistantFetcher.MAX_PAYLOAD_BYTES,
                        null,
                        Collections.<String, String>emptyMap(),
                        allowDirectFallback
                );
                SignedManifestVerifier.ManifestSlotResult slot = SignedManifestVerifier.verifyAndDecryptSlot(
                        new String(manifestBytes, StandardCharsets.UTF_8),
                        VpnBypassBuildConfig.getOperatorEd25519PubKey(),
                        dataSnapshot.clientSecret,
                        dataSnapshot.lastSeenManifestVersion,
                        System.currentTimeMillis() / 1000L
                );

                if (slot.getStatus() == SignedManifestVerifier.SlotStatus.REVOKED) {
                    handleSubscriptionRevoked(expectedGen);
                    return false;
                }
                if (slot.getStatus() == SignedManifestVerifier.SlotStatus.ACTIVE) {
                    synchronized (stateLock) {
                        if (generation.get() != expectedGen) {
                            return false;
                        }
                        vaultData.lastSeenManifestVersion = slot.getVersion();
                        vaultData.lastManifestRefreshEpochSec = System.currentTimeMillis() / 1000L;
                        vaultData.refreshIntervalSec = slot.getRefreshSec();
                        if (!slot.getMirrors().isEmpty()) {
                            vaultData.cachedMirrors = new ArrayList<>(slot.getMirrors());
                        }
                        if (!slot.getSubUrls().isEmpty()) {
                            vaultData.activeSubUrls = new ArrayList<>(slot.getSubUrls());
                        }
                        saveVaultQuietlyLocked();
                        dataSnapshot = vaultData.copy();
                    }
                }
            } catch (ManifestSecurityException e) {
                manifestSignatureRejected = true;
                SafeLogger.error(TAG, "Manifest verification failed", e);
                if (!silentOnTransientError || activeSessionCredentials == null) {
                    lastError = "Подпись манифеста отклонена";
                }
            } catch (IOException | RuntimeException e) {
                SafeLogger.warn(TAG, "Manifest fetch failed, trying cached subscription URLs");
            }
        }

        if (manifestSignatureRejected && dataSnapshot.activeSubUrls.isEmpty()) {
            return false;
        }

        List<String> subUrls = !dataSnapshot.activeSubUrls.isEmpty()
                ? dataSnapshot.activeSubUrls
                : dataSnapshot.initialSubUrls;
        if (subUrls.isEmpty()) {
            if ((!silentOnTransientError || activeSessionCredentials == null)
                    && (lastError == null || lastError.isEmpty())) {
                lastError = "В подписке отсутствуют URL серверов";
            }
            return false;
        }

        List<ClientFetchProfile> profiles = buildClientFetchProfiles(dataSnapshot.clientSecret, appContext);
        boolean anyHttpSuccessWithEmptyNodes = false;
        IOException lastFetchError = null;

        for (ClientFetchProfile profile : profiles) {
            if (generation.get() != expectedGen || Thread.currentThread().isInterrupted()) {
                return false;
            }
            try {
                byte[] subBytes = fetcher.fetchBytes(
                        subUrls,
                        proxyCreds,
                        SUBSCRIPTION_FETCH_TIMEOUT_MS,
                        SubscriptionParser.MAX_PAYLOAD_BYTES,
                        profile.userAgent,
                        profile.headers,
                        allowDirectFallback
                );
                List<OutboundNode> parsed = SubscriptionParser.parse(subBytes);
                List<OutboundNode> validated = new ArrayList<>(parsed.size());
                for (OutboundNode node : parsed) {
                    if (OutboundNodeValidator.isSafeAndValid(node)) {
                        validated.add(node);
                    }
                }
                if (!validated.isEmpty()) {
                    List<OutboundNode> previousNodes;
                    synchronized (stateLock) {
                        if (generation.get() != expectedGen) {
                            return false;
                        }
                        previousNodes = vaultData.cachedNodes;
                        vaultData.cachedNodes = validated;
                        vaultData.lastManifestRefreshEpochSec = System.currentTimeMillis() / 1000L;
                        saveVaultQuietlyLocked();
                        lastError = "";
                    }
                    nodeSelector.unblockNodesAllNetworks(
                            TunnelResiliencePolicy.findAddedOrModifiedNodeIds(previousNodes, validated));
                    return true;
                }
                anyHttpSuccessWithEmptyNodes = true;
                SafeLogger.warn(TAG, "Profile " + profile.userAgent + " returned 0 valid nodes; trying next profile");
            } catch (IOException e) {
                lastFetchError = e;
                SafeLogger.warn(TAG, "Profile " + profile.userAgent + " fetch failed: " + SafeLogger.redact(e.getMessage()));
            } catch (RuntimeException e) {
                SafeLogger.warn(TAG, "Profile " + profile.userAgent + " parse failed: " + SafeLogger.redact(e.getMessage()));
            }
        }

        if (!silentOnTransientError || activeSessionCredentials == null) {
            if (anyHttpSuccessWithEmptyNodes) {
                lastError = "Подписка загружена, но серверы не распознаны";
            } else {
                String detail = extractHttpFailureDetail(lastFetchError);
                lastError = detail.isEmpty()
                        ? "Не удалось загрузить подписку (HTTP/таймаут)"
                        : "Не удалось загрузить подписку (" + detail + ")";
            }
        }
        return false;
    }

    private void handleSubscriptionRevoked(long expectedGen) {
        synchronized (stateLock) {
            if (generation.get() != expectedGen) {
                return;
            }
            generation.incrementAndGet();
            cancelActiveConnectLocked();
            stateMachine.onSubscriptionRevoked();
            if (stateMachine.consumeVaultWipeRequested() && vault != null) {
                vault.wipeAll();
            }
            vaultData = new AndroidKeystoreVault.VaultData();
            nodeSelector.clearNegativeCache();
            cancelTimersLocked();
            pendingReselectAfterCall = false;
            consecutiveWatchdogChecks = 0;
            consecutiveErrorRecoveryAttempts = 0;
            stopXrayAndClearSessionLocked(false);
            lastError = "Подписка отозвана оператором";
            applyCurrentRoutingLocked();
            updateNotificationsKeepaliveLocked();
            signalReadyWaiters();
        }
        notifyUiChanged();
    }

    private long measurePhase1RttMs(OutboundNode node, int timeoutMs) {
        if (Thread.currentThread().isInterrupted()) {
            return -1L;
        }
        long tcpRtt = LibXrayBridge.measureTcpRtt(node.getHost(), node.getPort(), timeoutMs);
        if (tcpRtt > 0L) {
            return tcpRtt;
        }
        if (node.getProtocol() == OutboundNode.Protocol.HYSTERIA2
                || node.getProtocol() == OutboundNode.Protocol.WIREGUARD) {
            if (node.getPort() != 443) {
                long tcp443 = LibXrayBridge.measureTcpRtt(node.getHost(), 443, Math.min(timeoutMs, 1000));
                if (tcp443 > 0L) {
                    return tcp443;
                }
            }
            try {
                InetAddress resolved = InetAddress.getByName(node.getHost());
                if (resolved != null) {
                    return 250L;
                }
            } catch (IOException ignored) {
            }
        }
        return -1L;
    }

    private Map<String, TwoStageNodeSelector.TunnelCheckResult> verifyCandidatesWithXray(
            List<OutboundNode> topCandidates,
            int timeoutMs
    ) {
        if (topCandidates == null || topCandidates.isEmpty() || Thread.currentThread().isInterrupted()) {
            return Collections.emptyMap();
        }

        List<OutboundNode> validCandidates = new ArrayList<>(topCandidates.size());
        SessionCredentials validationCreds = SessionCredentials.of(10808, 0, "checku", "checkp");
        for (OutboundNode candidate : topCandidates) {
            if (Thread.currentThread().isInterrupted()) {
                return Collections.emptyMap();
            }
            try {
                String singleConfig = XrayConfigSynthesizer.synthesizeOperationalConfig(
                        candidate, validationCreds, false);
                if (LibXrayBridge.validateConfig(singleConfig)) {
                    validCandidates.add(candidate);
                } else {
                    SafeLogger.warn(TAG, "Skipping incompatible candidate node " + candidate.getId());
                }
            } catch (RuntimeException e) {
                SafeLogger.warn(TAG, "Skipping candidate node due to config synthesis error: " + e.getMessage());
            }
        }
        if (validCandidates.isEmpty()) {
            return Collections.emptyMap();
        }

        List<Integer> ports;
        SessionCredentials probeCreds;
        try {
            ports = allocateDistinctLoopbackPorts(validCandidates.size() + 1);
            int dummySocksPort = ports.remove(ports.size() - 1);
            probeCreds = SessionCredentials.generate(dummySocksPort, 0);
            String probeConfig = XrayConfigSynthesizer.synthesizeMultiProbeConfig(validCandidates, ports, probeCreds);
            LibXrayBridge.startInstance(PROBE_INSTANCE_ID, probeConfig);
        } catch (IOException | RuntimeException e) {
            SafeLogger.error(TAG, "Failed to start multi-candidate probe instance", e);
            return Collections.emptyMap();
        }

        Map<String, TwoStageNodeSelector.TunnelCheckResult> results = new ConcurrentHashMap<>();
        ExecutorService probeExecutor = Executors.newFixedThreadPool(
                Math.min(validCandidates.size(), 6),
                r -> {
                    Thread t = new Thread(r, "vpnbypass-p2-verify");
                    t.setDaemon(true);
                    return t;
                }
        );

        try {
            CountDownLatch latch = new CountDownLatch(validCandidates.size());
            for (int i = 0; i < validCandidates.size(); i++) {
                final OutboundNode candidate = validCandidates.get(i);
                final int localPort = ports.get(i);
                final String user = probeCreds.getUsername();
                final String pass = probeCreds.getPassword();

                probeExecutor.execute(() -> {
                    try {
                        if (Thread.currentThread().isInterrupted()) {
                            return;
                        }
                        long rtt = LibXrayBridge.verifyTelegramMtprotoViaSocks5(localPort, user, pass, timeoutMs);
                        if (Thread.currentThread().isInterrupted()) {
                            return;
                        }
                        if (rtt > 0L) {
                            boolean udpOk = candidate.isUdpCapable()
                                    && LibXrayBridge.verifySocks5UdpAssociate(localPort, user, pass, timeoutMs);
                            results.put(candidate.getId(), new TwoStageNodeSelector.TunnelCheckResult(rtt, udpOk));
                        }
                    } catch (RuntimeException e) {
                        SafeLogger.warn(TAG, "Candidate verification error: " + e.getMessage());
                    } finally {
                        latch.countDown();
                    }
                });
            }
            latch.await(timeoutMs + 1000L, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            probeExecutor.shutdownNow();
            LibXrayBridge.stopInstance(PROBE_INSTANCE_ID);
        }
        return results;
    }

    private static final class ClientFetchProfile {
        final String userAgent;
        final Map<String, String> headers;

        ClientFetchProfile(String userAgent, Map<String, String> headers) {
            this.userAgent = userAgent;
            this.headers = headers;
        }
    }

    private static List<ClientFetchProfile> buildClientFetchProfiles(byte[] clientSecret, Context context) {
        List<ClientFetchProfile> profiles = new ArrayList<>(4);
        Map<String, String> empty = Collections.emptyMap();
        profiles.add(new ClientFetchProfile("v2rayNG/1.10.16", empty));

        Map<String, String> happHeaders = new LinkedHashMap<>();
        happHeaders.put("X-HWID", computeDeterministicHwid(clientSecret, context));
        happHeaders.put("X-Device-OS", "Android");
        happHeaders.put("X-Ver-OS", sanitizeHeaderField(Build.VERSION.RELEASE, "14"));
        happHeaders.put("X-Device-Model", sanitizeHeaderField(Build.MODEL, "Android"));
        profiles.add(new ClientFetchProfile("Happ/2.5.0/android", Collections.unmodifiableMap(happHeaders)));

        profiles.add(new ClientFetchProfile("HiddifyNext/2.5.7 (android) like ClashMeta v2ray sing-box", empty));
        profiles.add(new ClientFetchProfile("clash-verge/v2.2.3", empty));
        return profiles;
    }

    private static String computeDeterministicHwid(byte[] clientSecret, Context context) {
        String pkg = context != null && context.getPackageName() != null
                ? context.getPackageName()
                : "org.telegram.messenger";
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            if (clientSecret != null && clientSecret.length > 0) {
                md.update(clientSecret);
            }
            md.update((":" + pkg).getBytes(StandardCharsets.UTF_8));
            byte[] digest = md.digest();
            char[] hex = new char[16];
            char[] alphabet = "0123456789abcdef".toCharArray();
            for (int i = 0; i < 8; i++) {
                int v = digest[i] & 0xFF;
                hex[i * 2] = alphabet[v >>> 4];
                hex[i * 2 + 1] = alphabet[v & 0x0F];
            }
            return new String(hex);
        } catch (NoSuchAlgorithmException e) {
            return "0000000000000000";
        }
    }

    private static String sanitizeHeaderField(String raw, String fallback) {
        if (raw == null) {
            return fallback;
        }
        StringBuilder sb = new StringBuilder(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c >= 0x20 && c < 0x7F) {
                sb.append(c);
            }
        }
        String cleaned = sb.toString().trim();
        return cleaned.isEmpty() ? fallback : cleaned;
    }

    private static String extractHttpFailureDetail(Throwable error) {
        Throwable cur = error;
        while (cur != null) {
            String msg = cur.getMessage();
            if (msg != null) {
                int idx = msg.indexOf("Unexpected HTTP status ");
                if (idx >= 0) {
                    return "HTTP " + msg.substring(idx + "Unexpected HTTP status ".length()).trim();
                }
            }
            cur = cur.getCause();
        }
        return "";
    }

    private void scheduleIdleSleepIfNeededLocked() {
        cancelIdleSleepTimerLocked();
        long deadline = stateMachine.getSleepDeadlineMs();
        if (deadline <= 0L) {
            return;
        }
        long delayMs = Math.max(100L, deadline - System.currentTimeMillis() + 50L);
        idleSleepFuture = timerExecutor.schedule(this::onIdleSleepCheckTick, delayMs, TimeUnit.MILLISECONDS);
    }

    private void cancelTimersLocked() {
        cancelIdleSleepTimerLocked();
        cancelNetworkChangeTimerLocked();
        cancelAutoRefreshTimerLocked();
        cancelWatchdogTimerLocked();
        cancelErrorRecoveryTimerLocked();
    }

    private void cancelIdleSleepTimerLocked() {
        ScheduledFuture<?> future = idleSleepFuture;
        if (future != null) {
            future.cancel(false);
            idleSleepFuture = null;
        }
    }

    private void cancelNetworkChangeTimerLocked() {
        ScheduledFuture<?> future = networkChangeFuture;
        if (future != null) {
            future.cancel(false);
            networkChangeFuture = null;
        }
    }

    private void cancelAutoRefreshTimerLocked() {
        ScheduledFuture<?> future = autoRefreshFuture;
        if (future != null) {
            future.cancel(false);
            autoRefreshFuture = null;
        }
    }

    private void cancelWatchdogTimerLocked() {
        ScheduledFuture<?> future = watchdogFuture;
        if (future != null) {
            future.cancel(false);
            watchdogFuture = null;
        }
    }

    private void cancelErrorRecoveryTimerLocked() {
        ScheduledFuture<?> future = errorRecoveryFuture;
        if (future != null) {
            future.cancel(false);
            errorRecoveryFuture = null;
        }
    }

    private void scheduleAutoRefreshIfNeededLocked() {
        cancelAutoRefreshTimerLocked();
        if (!TunnelResiliencePolicy.shouldScheduleAutoRefresh(stateMachine.getState())
                || !vaultData.hasCredential()) {
            return;
        }
        long delayMs = TunnelResiliencePolicy.computeNextAutoRefreshDelayMs(
                vaultData.lastManifestRefreshEpochSec,
                vaultData.refreshIntervalSec,
                lastAutoRefreshAttemptMs,
                System.currentTimeMillis()
        );
        final long expectedGen = generation.get();
        autoRefreshFuture = timerExecutor.schedule(
                () -> onAutoRefreshTimerTick(expectedGen),
                delayMs,
                TimeUnit.MILLISECONDS
        );
    }

    private void scheduleErrorRecoveryIfNeededLocked() {
        cancelErrorRecoveryTimerLocked();
        if (!stateMachine.shouldAttemptErrorRecovery()) {
            return;
        }
        long delayMs = TunnelResiliencePolicy.computeErrorRecoveryDelayMs(consecutiveErrorRecoveryAttempts);
        final long expectedGen = generation.get();
        errorRecoveryFuture = timerExecutor.schedule(
                () -> onErrorRecoveryTick(expectedGen),
                delayMs,
                TimeUnit.MILLISECONDS
        );
    }

    private void scheduleWatchdogIfNeededLocked(boolean replace) {
        if (!replace && watchdogFuture != null && !watchdogFuture.isDone()) {
            return;
        }
        cancelWatchdogTimerLocked();
        if (!TunnelResiliencePolicy.shouldScheduleAutoRefresh(stateMachine.getState())
                || activeSessionCredentials == null
                || !isNetworkOnlineSafe()) {
            return;
        }
        long delayMs = TunnelResiliencePolicy.computeWatchdogDelayMs(consecutiveWatchdogChecks);
        final long expectedGen = generation.get();
        watchdogFuture = timerExecutor.schedule(
                () -> onWatchdogTimerTick(expectedGen),
                delayMs,
                TimeUnit.MILLISECONDS
        );
    }

    private void triggerSeamlessReselectLocked() {
        generation.incrementAndGet();
        cancelActiveConnectLocked();
        lastError = "";
        scheduleConnectAsync(true);
    }

    private int getTelegramConnectionStateSafe() {
        PlatformCallbacks cb = callbacks;
        return cb != null ? cb.getTelegramConnectionState() : 0;
    }

    private boolean isNetworkOnlineSafe() {
        PlatformCallbacks cb = callbacks;
        return cb != null && cb.isNetworkOnline();
    }

    private void nudgeTelegramReconnectSafe() {
        PlatformCallbacks cb = callbacks;
        if (cb != null) {
            cb.nudgeTelegramReconnect();
        }
    }

    private void onAutoRefreshTimerTick(long expectedGen) {
        synchronized (stateLock) {
            if (!initialized
                    || generation.get() != expectedGen
                    || !TunnelResiliencePolicy.shouldScheduleAutoRefresh(stateMachine.getState())
                    || !vaultData.hasCredential()) {
                return;
            }
            if (inFlightJobs.get() > 0 || !maintenanceInFlight.compareAndSet(false, true)) {
                scheduleAutoRefreshIfNeededLocked();
                return;
            }
        }
        connectExecutor.execute(() -> {
            try {
                lastAutoRefreshAttemptMs = System.currentTimeMillis();
                boolean refreshed = refreshSubscriptionInternal(expectedGen, true);
                if (refreshed) {
                    lastAutoRefreshAttemptMs = 0L;
                }
                synchronized (stateLock) {
                    if (!initialized
                            || generation.get() != expectedGen
                            || !stateMachine.isEnabled()
                            || !stateMachine.shouldRunXrayCore()) {
                        return;
                    }
                    scheduleAutoRefreshIfNeededLocked();
                    if (refreshed) {
                        OutboundNode active = stateMachine.getActiveNode();
                        if (active != null && TunnelResiliencePolicy.findMatchingWireConfig(vaultData.cachedNodes, active) == null) {
                            if (activeCalls.get() > 0) {
                                pendingReselectAfterCall = true;
                            } else {
                                triggerSeamlessReselectLocked();
                            }
                        }
                    }
                }
            } finally {
                maintenanceInFlight.set(false);
            }
        });
    }

    private void onErrorRecoveryTick(long expectedGen) {
        synchronized (stateLock) {
            if (!initialized
                    || generation.get() != expectedGen
                    || !stateMachine.shouldAttemptErrorRecovery()) {
                return;
            }
            consecutiveErrorRecoveryAttempts++;
            stateMachine.onRetryRequested(System.currentTimeMillis());
            applyCurrentRoutingLocked();
            scheduleConnectAsync(false);
        }
        notifyUiChanged();
    }

    private void onWatchdogTimerTick(long expectedGen) {
        final SessionCredentials creds;
        final OutboundNode suspectNode;
        synchronized (stateLock) {
            if (!initialized
                    || generation.get() != expectedGen
                    || !TunnelResiliencePolicy.shouldScheduleAutoRefresh(stateMachine.getState())
                    || activeSessionCredentials == null) {
                return;
            }
            int tgState = getTelegramConnectionStateSafe();
            if (TunnelResiliencePolicy.isTelegramStateHealthy(tgState)
                    || !TunnelResiliencePolicy.isTelegramStateDegraded(tgState)) {
                consecutiveWatchdogChecks = 0;
                return;
            }
            if (!isNetworkOnlineSafe()
                    || activeCalls.get() > 0
                    || inFlightJobs.get() > 0
                    || !maintenanceInFlight.compareAndSet(false, true)) {
                if (isNetworkOnlineSafe()) {
                    scheduleWatchdogIfNeededLocked(true);
                }
                return;
            }
            creds = activeSessionCredentials;
            suspectNode = stateMachine.getActiveNode();
        }
        connectExecutor.execute(() -> {
            try {
                long rtt = LibXrayBridge.verifyTelegramMtprotoViaSocks5(
                        creds.getSocksPort(),
                        creds.getUsername(),
                        creds.getPassword(),
                        TunnelResiliencePolicy.WATCHDOG_MTPROTO_PROBE_TIMEOUT_MS
                );
                synchronized (stateLock) {
                    if (!initialized
                            || generation.get() != expectedGen
                            || activeSessionCredentials != creds
                            || !TunnelResiliencePolicy.shouldScheduleAutoRefresh(stateMachine.getState())
                            || !TunnelResiliencePolicy.isTelegramStateDegraded(getTelegramConnectionStateSafe())) {
                        return;
                    }
                    if (rtt > 0L) {
                        consecutiveWatchdogChecks++;
                        nudgeTelegramReconnectSafe();
                        scheduleWatchdogIfNeededLocked(true);
                    } else {
                        long nowMs = System.currentTimeMillis();
                        if (TunnelResiliencePolicy.canTriggerWatchdogFailover(
                                stateMachine.getState(),
                                isNetworkOnlineSafe(),
                                activeCalls.get(),
                                lastWatchdogFailoverMs,
                                nowMs)) {
                            if (suspectNode != null) {
                                nodeSelector.markNodeBlockedForTelegram(safeNetworkKey(), suspectNode.getId(), nowMs);
                            }
                            lastWatchdogFailoverMs = nowMs;
                            consecutiveWatchdogChecks = 0;
                            triggerSeamlessReselectLocked();
                        } else {
                            consecutiveWatchdogChecks++;
                            scheduleWatchdogIfNeededLocked(true);
                        }
                    }
                }
            } finally {
                maintenanceInFlight.set(false);
            }
        });
    }

    private void onIdleSleepCheckTick() {
        synchronized (stateLock) {
            if (!initialized || !stateMachine.isEnabled()) {
                return;
            }
            BypassLifecycleStateMachine.State before = stateMachine.getState();
            stateMachine.onCheckIdleSleep(System.currentTimeMillis());
            BypassLifecycleStateMachine.State after = stateMachine.getState();
            if (before == after) {
                scheduleIdleSleepIfNeededLocked();
                return;
            }
            if (after == BypassLifecycleStateMachine.State.SLEEPING_CLOUD_PUSH) {
                cancelAutoRefreshTimerLocked();
                cancelWatchdogTimerLocked();
                stopXrayAndClearSessionLocked(true);
                LibXrayBridge.freeMemory();
                applyCurrentRoutingLocked();
                updateNotificationsKeepaliveLocked();
            } else if (after == BypassLifecycleStateMachine.State.ACTIVE_KEEPALIVE) {
                updateNotificationsKeepaliveLocked();
                scheduleAutoRefreshIfNeededLocked();
            }
        }
        notifyUiChanged();
    }

    private void stopXrayAndClearSessionLocked(boolean keepWebViewFailClosed) {
        LibXrayBridge.stopAll();
        activeSessionCredentials = null;
        httpInboundActive = false;
        if (appContext != null) {
            if (keepWebViewFailClosed && webViewRefCount.get() > 0) {
                WebViewProxyBridge.applyFailClosed(appContext);
            } else {
                WebViewProxyBridge.clearProxyOverride(appContext);
            }
        }
    }

    private void applyCurrentRoutingLocked() {
        PlatformCallbacks cb = callbacks;
        if (cb != null) {
            cb.applyRoutingDirective(stateMachine.getRoutingDirective());
        }
    }

    private void updateNotificationsKeepaliveLocked() {
        PlatformCallbacks cb = callbacks;
        if (cb != null) {
            cb.setNotificationsKeepaliveEnabled(stateMachine.shouldRunNotificationsService());
        }
    }

    private void saveVaultQuietlyLocked() {
        if (vault == null) {
            return;
        }
        try {
            vault.save(vaultData);
        } catch (IOException e) {
            SafeLogger.error(TAG, "Failed to persist encrypted vault", e);
        }
    }

    private void notifyUiChanged() {
        PlatformCallbacks cb = callbacks;
        if (cb != null) {
            cb.onStatusChanged();
        }
    }

    private void signalReadyWaiters() {
        synchronized (readyWaitLock) {
            readyWaitLock.notifyAll();
        }
    }

    private String safeNetworkKey() {
        PlatformCallbacks cb = callbacks;
        if (cb == null) {
            return "default";
        }
        String key = cb.getNetworkKey();
        return key != null && !key.isEmpty() ? key : "default";
    }

    private static List<String> mergeUrls(List<String> first, List<String> second, List<String> third) {
        Set<String> merged = new LinkedHashSet<>();
        addNonEmpty(merged, first);
        addNonEmpty(merged, second);
        addNonEmpty(merged, third);
        return new ArrayList<>(merged);
    }

    private static void addNonEmpty(Set<String> target, List<String> src) {
        if (src == null) {
            return;
        }
        for (String item : src) {
            if (item != null) {
                String trimmed = item.trim();
                if (!trimmed.isEmpty()) {
                    target.add(trimmed);
                }
            }
        }
    }

    private static List<Integer> allocateDistinctLoopbackPorts(int count) throws IOException {
        List<ServerSocket> sockets = new ArrayList<>(count);
        List<Integer> ports = new ArrayList<>(count);
        try {
            InetAddress loopback = InetAddress.getByName("127.0.0.1");
            for (int i = 0; i < count; i++) {
                ServerSocket ss = new ServerSocket(0, 1, loopback);
                ss.setReuseAddress(true);
                sockets.add(ss);
                ports.add(ss.getLocalPort());
            }
            return ports;
        } finally {
            for (ServerSocket ss : sockets) {
                try {
                    ss.close();
                } catch (IOException ignored) {
                }
            }
        }
    }
}
