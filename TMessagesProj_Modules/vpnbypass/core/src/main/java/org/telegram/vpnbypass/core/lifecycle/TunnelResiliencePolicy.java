package org.telegram.vpnbypass.core.lifecycle;

import org.telegram.vpnbypass.core.model.OutboundNode;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Pure-Java resilience policy for scheduled subscription refreshes, emergency refetch on
 * total cached-node failure, Telegram MTProto connection watchdog, and error-state recovery.
 */
public final class TunnelResiliencePolicy {

    public static final int DEFAULT_REFRESH_INTERVAL_SEC = 21_600;
    public static final int MIN_REFRESH_INTERVAL_SEC = 300;
    public static final long MIN_AUTO_REFRESH_DELAY_MS = 60_000L;
    public static final long AUTO_REFRESH_FAILURE_BACKOFF_MS = 15L * 60_000L;
    public static final long MIN_FRESH_SUBSCRIPTION_AGE_MS = 45_000L;
    public static final long EMERGENCY_REFETCH_COOLDOWN_MS = 60_000L;
    public static final long WATCHDOG_INITIAL_DEBOUNCE_MS = 8_000L;
    public static final long WATCHDOG_MAX_BACKOFF_MS = 60_000L;
    public static final long WATCHDOG_FAILOVER_COOLDOWN_MS = 15_000L;
    public static final int WATCHDOG_MTPROTO_PROBE_TIMEOUT_MS = 3_500;
    public static final long ERROR_RECOVERY_INITIAL_DELAY_MS = 30_000L;
    public static final long ERROR_RECOVERY_MAX_DELAY_MS = 120_000L;

    public static final int TG_STATE_CONNECTING = 1;
    public static final int TG_STATE_WAITING_FOR_NETWORK = 2;
    public static final int TG_STATE_CONNECTED = 3;
    public static final int TG_STATE_CONNECTING_TO_PROXY = 4;
    public static final int TG_STATE_UPDATING = 5;

    private TunnelResiliencePolicy() {
    }

    public static boolean shouldScheduleAutoRefresh(BypassLifecycleStateMachine.State state) {
        return state == BypassLifecycleStateMachine.State.ACTIVE_TUNNEL
                || state == BypassLifecycleStateMachine.State.ACTIVE_KEEPALIVE;
    }

    public static long computeNextAutoRefreshDelayMs(
            long lastRefreshEpochSec,
            int refreshIntervalSec,
            long lastAutoAttemptMs,
            long nowMs
    ) {
        long intervalMs = Math.max(
                MIN_REFRESH_INTERVAL_SEC,
                refreshIntervalSec > 0 ? refreshIntervalSec : DEFAULT_REFRESH_INTERVAL_SEC
        ) * 1000L;
        long dueMs = (lastRefreshEpochSec > 0L) ? (lastRefreshEpochSec * 1000L + intervalMs) : nowMs;
        if (lastAutoAttemptMs > 0L && lastAutoAttemptMs > lastRefreshEpochSec * 1000L) {
            dueMs = Math.max(dueMs, lastAutoAttemptMs + AUTO_REFRESH_FAILURE_BACKOFF_MS);
        }
        return Math.max(MIN_AUTO_REFRESH_DELAY_MS, dueMs - nowMs);
    }

    public static boolean shouldRefetchOnAllNodesFailed(
            boolean refreshedThisAttempt,
            long lastRefreshEpochSec,
            long lastEmergencyRefetchMs,
            long nowMs
    ) {
        if (refreshedThisAttempt) {
            return false;
        }
        if (lastRefreshEpochSec > 0L && (nowMs - lastRefreshEpochSec * 1000L) < MIN_FRESH_SUBSCRIPTION_AGE_MS) {
            return false;
        }
        if (lastEmergencyRefetchMs > 0L && (nowMs - lastEmergencyRefetchMs) < EMERGENCY_REFETCH_COOLDOWN_MS) {
            return false;
        }
        return true;
    }

    public static boolean isTelegramStateDegraded(int tgState) {
        return tgState == TG_STATE_CONNECTING || tgState == TG_STATE_CONNECTING_TO_PROXY;
    }

    public static boolean isTelegramStateHealthy(int tgState) {
        return tgState == TG_STATE_CONNECTED || tgState == TG_STATE_UPDATING;
    }

    public static long computeWatchdogDelayMs(int consecutiveChecks) {
        return Math.min(
                WATCHDOG_MAX_BACKOFF_MS,
                WATCHDOG_INITIAL_DEBOUNCE_MS * (1L << Math.min(Math.max(0, consecutiveChecks), 3))
        );
    }

    public static boolean canTriggerWatchdogFailover(
            BypassLifecycleStateMachine.State state,
            boolean networkOnline,
            int activeCalls,
            long lastFailoverMs,
            long nowMs
    ) {
        return shouldScheduleAutoRefresh(state)
                && networkOnline
                && activeCalls <= 0
                && (lastFailoverMs <= 0L || (nowMs - lastFailoverMs) >= WATCHDOG_FAILOVER_COOLDOWN_MS);
    }

    public static long computeErrorRecoveryDelayMs(int consecutiveAttempts) {
        return Math.min(
                ERROR_RECOVERY_MAX_DELAY_MS,
                ERROR_RECOVERY_INITIAL_DELAY_MS * (1L << Math.min(Math.max(0, consecutiveAttempts), 2))
        );
    }

    public static boolean isSameEffectiveNodeConfig(OutboundNode a, OutboundNode b) {
        if (a == b) {
            return a != null;
        }
        if (a == null || b == null) {
            return false;
        }
        return a.getPort() == b.getPort()
                && a.isUdpCapable() == b.isUdpCapable()
                && a.isAllowInsecure() == b.isAllowInsecure()
                && a.getAlterId() == b.getAlterId()
                && a.isGrpcMultiMode() == b.isGrpcMultiMode()
                && a.getUpMbps() == b.getUpMbps()
                && a.getDownMbps() == b.getDownMbps()
                && a.getHopInterval() == b.getHopInterval()
                && a.getMtu() == b.getMtu()
                && Objects.equals(a.getId(), b.getId())
                && a.getProtocol() == b.getProtocol()
                && a.getTransport() == b.getTransport()
                && a.getSecurity() == b.getSecurity()
                && Objects.equals(a.getHost(), b.getHost())
                && Objects.equals(a.getCredential(), b.getCredential())
                && Objects.equals(a.getCipher(), b.getCipher())
                && Objects.equals(a.getFlow(), b.getFlow())
                && Objects.equals(a.getPath(), b.getPath())
                && Objects.equals(a.getHostHeader(), b.getHostHeader())
                && Objects.equals(a.getServiceName(), b.getServiceName())
                && Objects.equals(a.getXhttpMode(), b.getXhttpMode())
                && Objects.equals(a.getXhttpExtraJson(), b.getXhttpExtraJson())
                && Objects.equals(a.getTcpHeaderType(), b.getTcpHeaderType())
                && Objects.equals(a.getSni(), b.getSni())
                && Objects.equals(a.getAlpn(), b.getAlpn())
                && Objects.equals(a.getFingerprint(), b.getFingerprint())
                && Objects.equals(a.getRealityPublicKey(), b.getRealityPublicKey())
                && Objects.equals(a.getRealityShortId(), b.getRealityShortId())
                && Objects.equals(a.getRealitySpiderX(), b.getRealitySpiderX())
                && Objects.equals(a.getPinnedPeerCertSha256(), b.getPinnedPeerCertSha256())
                && Objects.equals(a.getObfsType(), b.getObfsType())
                && Objects.equals(a.getObfsPassword(), b.getObfsPassword())
                && Objects.equals(a.getHopPorts(), b.getHopPorts())
                && Objects.equals(a.getAddresses(), b.getAddresses())
                && Objects.equals(a.getPeerPublicKey(), b.getPeerPublicKey())
                && Objects.equals(a.getPreSharedKey(), b.getPreSharedKey())
                && Objects.equals(a.getReserved(), b.getReserved());
    }

    public static OutboundNode findMatchingWireConfig(List<OutboundNode> nodes, OutboundNode target) {
        if (nodes == null || target == null) {
            return null;
        }
        for (int i = 0; i < nodes.size(); i++) {
            OutboundNode node = nodes.get(i);
            if (isSameEffectiveNodeConfig(node, target)) {
                return node;
            }
        }
        return null;
    }

    public static Set<String> findAddedOrModifiedNodeIds(List<OutboundNode> previousNodes, List<OutboundNode> updatedNodes) {
        Set<String> changedIds = new LinkedHashSet<>();
        if (updatedNodes == null || updatedNodes.isEmpty()) {
            return changedIds;
        }
        for (int i = 0; i < updatedNodes.size(); i++) {
            OutboundNode node = updatedNodes.get(i);
            if (node != null && findMatchingWireConfig(previousNodes, node) == null) {
                changedIds.add(node.getId());
            }
        }
        return changedIds;
    }
}
