package org.telegram.vpnbypass.core.lifecycle;

import org.telegram.vpnbypass.core.model.OutboundNode;
import org.telegram.vpnbypass.core.security.SessionCredentials;

import java.util.Objects;

/**
 * Thread-safe fail-closed lifecycle and power state machine for the VPN bypass runtime.
 *
 * <p>While bypass is enabled, routing NEVER falls back to {@link RoutingMode#DIRECT}:
 * warming up, sleeping for cloud push, and 100%-failure states emit
 * {@link RoutingMode#FAIL_CLOSED_DISCARD} ({@code 127.0.0.1:9}). Only explicit disable
 * or subscription revocation transitions routing back to {@link RoutingMode#DIRECT}.</p>
 */
public final class BypassLifecycleStateMachine {

    public static final long IDLE_SLEEP_DELAY_MS = 60_000L;
    public static final String FAIL_CLOSED_HOST = "127.0.0.1";
    public static final int FAIL_CLOSED_DISCARD_PORT = 9;
    public static final String HUAWEI_PUSH_FAILED = "__HUAWEI_FAILED__";
    public static final String FIREBASE_PUSH_FAILED = "__FIREBASE_FAILED__";

    public enum State {
        DISABLED,
        WARMING_UP,
        ACTIVE_TUNNEL,
        SLEEPING_CLOUD_PUSH,
        ACTIVE_KEEPALIVE,
        ERROR_NO_TELEGRAM_NODES,
        REVOKED
    }

    public enum RoutingMode {
        DIRECT,
        FAIL_CLOSED_DISCARD,
        LOCAL_SOCKS5
    }

    public static final class RoutingDirective {
        public final RoutingMode mode;
        public final String host;
        public final int socksPort;
        public final SessionCredentials credentials;

        public RoutingDirective(RoutingMode mode, String host, int socksPort, SessionCredentials credentials) {
            this.mode = Objects.requireNonNull(mode, "mode must not be null");
            this.host = host;
            this.socksPort = socksPort;
            this.credentials = credentials;
        }

        public static RoutingDirective direct() {
            return new RoutingDirective(RoutingMode.DIRECT, null, 0, null);
        }

        public static RoutingDirective failClosedDiscard() {
            return new RoutingDirective(RoutingMode.FAIL_CLOSED_DISCARD, FAIL_CLOSED_HOST, FAIL_CLOSED_DISCARD_PORT, null);
        }

        public static RoutingDirective localSocks5(SessionCredentials credentials) {
            Objects.requireNonNull(credentials, "credentials must not be null");
            return new RoutingDirective(RoutingMode.LOCAL_SOCKS5, credentials.getHost(), credentials.getSocksPort(), credentials);
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            if (!(o instanceof RoutingDirective that)) {
                return false;
            }
            return socksPort == that.socksPort
                    && mode == that.mode
                    && Objects.equals(host, that.host)
                    && Objects.equals(credentials, that.credentials);
        }

        @Override
        public int hashCode() {
            return Objects.hash(mode, host, socksPort, credentials);
        }

        @Override
        public String toString() {
            return "RoutingDirective{"
                    + "mode=" + mode
                    + ", host='" + host + '\''
                    + ", socksPort=" + socksPort
                    + ", credentials=" + (credentials == null ? "null" : credentials.toString())
                    + '}';
        }
    }

    private State state = State.DISABLED;
    private boolean enabled;
    private boolean foreground = true;
    private boolean screenOn = true;
    private int activeCalls;
    private int activeTransfers;
    private boolean cloudPushHealthy;
    private String rawPushStatus;

    private SessionCredentials credentials;
    private OutboundNode activeNode;
    private long activeRttMs = -1L;
    private long idleSinceMs = -1L;
    private long sleepDeadlineMs = -1L;
    private boolean vaultWipeRequested;

    public synchronized State getState() {
        return state;
    }

    public synchronized boolean isEnabled() {
        return enabled;
    }

    public synchronized RoutingDirective getRoutingDirective() {
        if (!enabled || state == State.DISABLED || state == State.REVOKED) {
            return RoutingDirective.direct();
        }
        if ((state == State.ACTIVE_TUNNEL || state == State.ACTIVE_KEEPALIVE) && credentials != null) {
            return RoutingDirective.localSocks5(credentials);
        }
        return RoutingDirective.failClosedDiscard();
    }

    public synchronized boolean shouldRunXrayCore() {
        if (!enabled) {
            return false;
        }
        return state == State.WARMING_UP
                || state == State.ACTIVE_TUNNEL
                || state == State.ACTIVE_KEEPALIVE;
    }

    public synchronized boolean shouldRunNotificationsService() {
        return enabled && state == State.ACTIVE_KEEPALIVE;
    }

    public synchronized boolean shouldAttemptErrorRecovery() {
        return enabled && state == State.ERROR_NO_TELEGRAM_NODES && (!isIdle() || !isEffectivePushHealthy());
    }

    public synchronized boolean consumeVaultWipeRequested() {
        boolean requested = vaultWipeRequested;
        vaultWipeRequested = false;
        return requested;
    }

    public synchronized long getSleepDeadlineMs() {
        return sleepDeadlineMs;
    }

    public synchronized OutboundNode getActiveNode() {
        return activeNode;
    }

    public synchronized long getActiveRttMs() {
        return activeRttMs;
    }

    public synchronized void onEnableChanged(boolean enable, long nowMs) {
        if (!enable) {
            enabled = false;
            if (state != State.REVOKED) {
                state = State.DISABLED;
            }
            clearSessionData();
            idleSinceMs = -1L;
            sleepDeadlineMs = -1L;
            return;
        }

        enabled = true;
        if (state == State.DISABLED || state == State.REVOKED || state == State.ERROR_NO_TELEGRAM_NODES) {
            clearSessionData();
            state = State.WARMING_UP;
            idleSinceMs = isIdle() ? nowMs : -1L;
            sleepDeadlineMs = -1L;
        }
    }

    public synchronized void onTunnelReady(SessionCredentials creds, OutboundNode node, long rttMs) {
        if (creds == null) {
            throw new IllegalArgumentException("creds must not be null");
        }
        if (node == null) {
            throw new IllegalArgumentException("node must not be null");
        }
        if (!enabled || state == State.DISABLED || state == State.REVOKED) {
            return;
        }
        this.credentials = creds;
        this.activeNode = node;
        this.activeRttMs = rttMs;
        if (isIdle() && !isEffectivePushHealthy()) {
            this.state = State.ACTIVE_KEEPALIVE;
            this.sleepDeadlineMs = -1L;
        } else {
            this.state = State.ACTIVE_TUNNEL;
            if (isIdle() && idleSinceMs >= 0L) {
                this.sleepDeadlineMs = idleSinceMs + IDLE_SLEEP_DELAY_MS;
            } else {
                this.sleepDeadlineMs = -1L;
            }
        }
    }

    public synchronized void onAllNodesFailedTelegramCheck() {
        if (!enabled || state == State.DISABLED || state == State.REVOKED) {
            return;
        }
        clearSessionData();
        idleSinceMs = -1L;
        sleepDeadlineMs = -1L;
        state = State.ERROR_NO_TELEGRAM_NODES;
    }

    public synchronized void onRetryRequested(long nowMs) {
        if (!enabled || state == State.DISABLED || state == State.REVOKED) {
            return;
        }
        if (state == State.ERROR_NO_TELEGRAM_NODES || state == State.SLEEPING_CLOUD_PUSH) {
            clearSessionData();
            state = State.WARMING_UP;
            idleSinceMs = isIdle() ? nowMs : -1L;
            sleepDeadlineMs = -1L;
        }
    }

    public synchronized void onSubscriptionRevoked() {
        enabled = false;
        state = State.REVOKED;
        clearSessionData();
        idleSinceMs = -1L;
        sleepDeadlineMs = -1L;
        vaultWipeRequested = true;
    }

    public synchronized void onAppVisibilityChanged(boolean foreground, boolean screenOn, long nowMs) {
        boolean wasIdle = isIdle();
        this.foreground = foreground;
        this.screenOn = screenOn;
        handleActivityOrIdleChange(wasIdle, nowMs);
    }

    public synchronized void onCallCountChanged(int activeCalls, long nowMs) {
        boolean wasIdle = isIdle();
        this.activeCalls = Math.max(0, activeCalls);
        handleActivityOrIdleChange(wasIdle, nowMs);
    }

    public synchronized void onActiveTransfersChanged(int activeTransfers, long nowMs) {
        boolean wasIdle = isIdle();
        this.activeTransfers = Math.max(0, activeTransfers);
        handleActivityOrIdleChange(wasIdle, nowMs);
    }

    public synchronized void onPushStatusUpdated(boolean cloudPushHealthy, String rawPushStatus, long nowMs) {
        this.cloudPushHealthy = cloudPushHealthy;
        this.rawPushStatus = rawPushStatus;
        if (!enabled) {
            return;
        }
        if (!isEffectivePushHealthy()) {
            if (state == State.SLEEPING_CLOUD_PUSH) {
                clearSessionData();
                state = State.WARMING_UP;
                sleepDeadlineMs = -1L;
            }
        } else if (state == State.ACTIVE_KEEPALIVE) {
            state = State.ACTIVE_TUNNEL;
            updateIdleTimestamps(nowMs);
        }
    }

    public synchronized void onCheckIdleSleep(long nowMs) {
        if (!enabled || state != State.ACTIVE_TUNNEL) {
            return;
        }
        if (!isIdle()) {
            idleSinceMs = -1L;
            sleepDeadlineMs = -1L;
            return;
        }
        if (idleSinceMs < 0L) {
            idleSinceMs = nowMs;
            sleepDeadlineMs = nowMs + IDLE_SLEEP_DELAY_MS;
            return;
        }
        if (sleepDeadlineMs < 0L) {
            sleepDeadlineMs = idleSinceMs + IDLE_SLEEP_DELAY_MS;
        }
        if (nowMs >= sleepDeadlineMs) {
            sleepDeadlineMs = -1L;
            if (isEffectivePushHealthy()) {
                clearSessionData();
                state = State.SLEEPING_CLOUD_PUSH;
            } else {
                state = State.ACTIVE_KEEPALIVE;
            }
        }
    }

    public synchronized void onPushWakeupReceived(long nowMs) {
        if (!enabled) {
            return;
        }
        if (state == State.SLEEPING_CLOUD_PUSH || state == State.ERROR_NO_TELEGRAM_NODES) {
            clearSessionData();
            state = State.WARMING_UP;
            idleSinceMs = isIdle() ? nowMs : -1L;
            sleepDeadlineMs = -1L;
        }
    }

    private void handleActivityOrIdleChange(boolean wasIdle, long nowMs) {
        if (!isIdle()) {
            idleSinceMs = -1L;
            sleepDeadlineMs = -1L;
            if (enabled) {
                if (state == State.SLEEPING_CLOUD_PUSH) {
                    clearSessionData();
                    state = State.WARMING_UP;
                } else if (state == State.ACTIVE_KEEPALIVE) {
                    state = State.ACTIVE_TUNNEL;
                } else if (wasIdle && state == State.ERROR_NO_TELEGRAM_NODES) {
                    clearSessionData();
                    state = State.WARMING_UP;
                }
            }
        } else {
            updateIdleTimestamps(nowMs);
        }
    }

    private void updateIdleTimestamps(long nowMs) {
        if (isIdle()) {
            if (idleSinceMs < 0L) {
                idleSinceMs = nowMs;
            }
            if (state == State.ACTIVE_TUNNEL && sleepDeadlineMs < 0L) {
                sleepDeadlineMs = idleSinceMs + IDLE_SLEEP_DELAY_MS;
            }
        } else {
            idleSinceMs = -1L;
            sleepDeadlineMs = -1L;
        }
    }

    private boolean isIdle() {
        return !foreground && !screenOn && activeCalls == 0 && activeTransfers == 0;
    }

    private boolean isEffectivePushHealthy() {
        return cloudPushHealthy
                && !HUAWEI_PUSH_FAILED.equals(rawPushStatus)
                && !FIREBASE_PUSH_FAILED.equals(rawPushStatus);
    }

    private void clearSessionData() {
        credentials = null;
        activeNode = null;
        activeRttMs = -1L;
    }
}
