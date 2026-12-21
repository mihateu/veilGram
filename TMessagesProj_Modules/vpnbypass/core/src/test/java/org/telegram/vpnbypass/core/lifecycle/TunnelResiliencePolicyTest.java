package org.telegram.vpnbypass.core.lifecycle;

import org.junit.Test;
import org.telegram.vpnbypass.core.lifecycle.BypassLifecycleStateMachine.State;
import org.telegram.vpnbypass.core.model.OutboundNode;

import java.util.Arrays;
import java.util.Collections;
import java.util.Set;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class TunnelResiliencePolicyTest {

    private static OutboundNode.Builder baseNodeBuilder() {
        return OutboundNode.builder()
                .displayName("EU-Node")
                .protocol(OutboundNode.Protocol.VLESS)
                .transport(OutboundNode.Transport.TCP)
                .security(OutboundNode.Security.REALITY)
                .host("203.0.113.10")
                .port(443)
                .credential("550e8400-e29b-41d4-a716-446655440000")
                .sni("example.com")
                .realityPublicKey("pubkey123")
                .realityShortId("abcd1234")
                .realitySpiderX("/path");
    }

    @Test
    public void shouldScheduleAutoRefresh_onlyForActiveTunnelOrKeepalive() {
        assertTrue(TunnelResiliencePolicy.shouldScheduleAutoRefresh(State.ACTIVE_TUNNEL));
        assertTrue(TunnelResiliencePolicy.shouldScheduleAutoRefresh(State.ACTIVE_KEEPALIVE));
        assertFalse(TunnelResiliencePolicy.shouldScheduleAutoRefresh(State.DISABLED));
        assertFalse(TunnelResiliencePolicy.shouldScheduleAutoRefresh(State.WARMING_UP));
        assertFalse(TunnelResiliencePolicy.shouldScheduleAutoRefresh(State.SLEEPING_CLOUD_PUSH));
        assertFalse(TunnelResiliencePolicy.shouldScheduleAutoRefresh(State.ERROR_NO_TELEGRAM_NODES));
        assertFalse(TunnelResiliencePolicy.shouldScheduleAutoRefresh(State.REVOKED));
    }

    @Test
    public void computeNextAutoRefreshDelayMs_handles6hIntervalMinFloorAnd15mFailureBackoff() {
        long nowMs = 1_700_000_000_000L;
        long lastRefreshSec = (nowMs / 1000L) - 3600L; // 1h ago

        // 6h default interval -> 5h remaining
        long remaining = TunnelResiliencePolicy.computeNextAutoRefreshDelayMs(lastRefreshSec, 0, 0L, nowMs);
        assertEquals(5L * 3600_000L, remaining);

        // Interval below 300s is clamped to 300s (so 200s -> 300s, already past if 1h ago -> 60s min delay)
        long clampedPastDue = TunnelResiliencePolicy.computeNextAutoRefreshDelayMs(lastRefreshSec, 100, 0L, nowMs);
        assertEquals(TunnelResiliencePolicy.MIN_AUTO_REFRESH_DELAY_MS, clampedPastDue);

        // Clamped 300s with fresh refresh 10s ago -> 290s remaining
        long freshRefreshSec = (nowMs / 1000L) - 10L;
        long clampedFresh = TunnelResiliencePolicy.computeNextAutoRefreshDelayMs(freshRefreshSec, 100, 0L, nowMs);
        assertEquals(290_000L, clampedFresh);

        // Failed auto-refresh attempt after last refresh applies 15m backoff
        long failedAttemptMs = nowMs - 60_000L;
        long withBackoff = TunnelResiliencePolicy.computeNextAutoRefreshDelayMs(lastRefreshSec, 300, failedAttemptMs, nowMs);
        assertEquals(14L * 60_000L, withBackoff);

        // Stale failed attempt older than last success does not extend delay
        long oldAttemptMs = (lastRefreshSec * 1000L) - 5_000L;
        long noBackoff = TunnelResiliencePolicy.computeNextAutoRefreshDelayMs(lastRefreshSec, 21_600, oldAttemptMs, nowMs);
        assertEquals(5L * 3600_000L, noBackoff);
    }

    @Test
    public void shouldRefetchOnAllNodesFailed_enforcesFreshnessCooldownAndSingleAttemptGuard() {
        long nowMs = 1_000_000_000L;
        long staleRefreshSec = (nowMs - 60_000L) / 1000L;
        long freshRefreshSec = (nowMs - 10_000L) / 1000L;

        assertTrue(TunnelResiliencePolicy.shouldRefetchOnAllNodesFailed(false, staleRefreshSec, 0L, nowMs));
        assertFalse(TunnelResiliencePolicy.shouldRefetchOnAllNodesFailed(true, staleRefreshSec, 0L, nowMs));
        assertFalse(TunnelResiliencePolicy.shouldRefetchOnAllNodesFailed(false, freshRefreshSec, 0L, nowMs));
        assertFalse(TunnelResiliencePolicy.shouldRefetchOnAllNodesFailed(false, staleRefreshSec, nowMs - 30_000L, nowMs));
        assertTrue(TunnelResiliencePolicy.shouldRefetchOnAllNodesFailed(false, staleRefreshSec, nowMs - 60_000L, nowMs));
        assertTrue(TunnelResiliencePolicy.shouldRefetchOnAllNodesFailed(false, 0L, 0L, nowMs));
    }

    @Test
    public void telegramStatesAndWatchdogAndErrorRecoveryDelays_matchPolicyBounds() {
        assertTrue(TunnelResiliencePolicy.isTelegramStateDegraded(TunnelResiliencePolicy.TG_STATE_CONNECTING));
        assertTrue(TunnelResiliencePolicy.isTelegramStateDegraded(TunnelResiliencePolicy.TG_STATE_CONNECTING_TO_PROXY));
        assertFalse(TunnelResiliencePolicy.isTelegramStateDegraded(TunnelResiliencePolicy.TG_STATE_WAITING_FOR_NETWORK));
        assertFalse(TunnelResiliencePolicy.isTelegramStateDegraded(TunnelResiliencePolicy.TG_STATE_CONNECTED));
        assertFalse(TunnelResiliencePolicy.isTelegramStateDegraded(TunnelResiliencePolicy.TG_STATE_UPDATING));

        assertTrue(TunnelResiliencePolicy.isTelegramStateHealthy(TunnelResiliencePolicy.TG_STATE_CONNECTED));
        assertTrue(TunnelResiliencePolicy.isTelegramStateHealthy(TunnelResiliencePolicy.TG_STATE_UPDATING));
        assertFalse(TunnelResiliencePolicy.isTelegramStateHealthy(TunnelResiliencePolicy.TG_STATE_CONNECTING));
        assertFalse(TunnelResiliencePolicy.isTelegramStateHealthy(TunnelResiliencePolicy.TG_STATE_WAITING_FOR_NETWORK));

        assertEquals(8_000L, TunnelResiliencePolicy.computeWatchdogDelayMs(-1));
        assertEquals(8_000L, TunnelResiliencePolicy.computeWatchdogDelayMs(0));
        assertEquals(16_000L, TunnelResiliencePolicy.computeWatchdogDelayMs(1));
        assertEquals(32_000L, TunnelResiliencePolicy.computeWatchdogDelayMs(2));
        assertEquals(60_000L, TunnelResiliencePolicy.computeWatchdogDelayMs(3));
        assertEquals(60_000L, TunnelResiliencePolicy.computeWatchdogDelayMs(10));

        long nowMs = 500_000L;
        assertTrue(TunnelResiliencePolicy.canTriggerWatchdogFailover(State.ACTIVE_TUNNEL, true, 0, 0L, nowMs));
        assertTrue(TunnelResiliencePolicy.canTriggerWatchdogFailover(State.ACTIVE_KEEPALIVE, true, 0, nowMs - 15_000L, nowMs));
        assertFalse(TunnelResiliencePolicy.canTriggerWatchdogFailover(State.WARMING_UP, true, 0, 0L, nowMs));
        assertFalse(TunnelResiliencePolicy.canTriggerWatchdogFailover(State.ACTIVE_TUNNEL, false, 0, 0L, nowMs));
        assertFalse(TunnelResiliencePolicy.canTriggerWatchdogFailover(State.ACTIVE_TUNNEL, true, 1, 0L, nowMs));
        assertFalse(TunnelResiliencePolicy.canTriggerWatchdogFailover(State.ACTIVE_TUNNEL, true, 0, nowMs - 14_999L, nowMs));

        assertEquals(30_000L, TunnelResiliencePolicy.computeErrorRecoveryDelayMs(-1));
        assertEquals(30_000L, TunnelResiliencePolicy.computeErrorRecoveryDelayMs(0));
        assertEquals(60_000L, TunnelResiliencePolicy.computeErrorRecoveryDelayMs(1));
        assertEquals(120_000L, TunnelResiliencePolicy.computeErrorRecoveryDelayMs(2));
        assertEquals(120_000L, TunnelResiliencePolicy.computeErrorRecoveryDelayMs(5));
    }

    @Test
    public void isSameEffectiveNodeConfigAndFindAddedOrModified_ignoresDisplayNameDetectsWireChanges() {
        OutboundNode base = baseNodeBuilder().build();
        OutboundNode renamed = baseNodeBuilder().displayName("EU-Node-Renamed").build();
        OutboundNode changedShortId = baseNodeBuilder().realityShortId("ff00ff00").build();
        OutboundNode changedSni = baseNodeBuilder().sni("other.example.com").build();
        OutboundNode changedPort = baseNodeBuilder().port(8443).build();
        OutboundNode changedSpiderX = baseNodeBuilder().realitySpiderX("/other").build();
        OutboundNode added = baseNodeBuilder().host("203.0.113.20").displayName("EU-2").build();

        assertFalse(TunnelResiliencePolicy.isSameEffectiveNodeConfig(null, base));
        assertFalse(TunnelResiliencePolicy.isSameEffectiveNodeConfig(base, null));
        assertFalse(TunnelResiliencePolicy.isSameEffectiveNodeConfig(null, null));

        assertTrue(TunnelResiliencePolicy.isSameEffectiveNodeConfig(base, renamed));
        assertFalse(TunnelResiliencePolicy.isSameEffectiveNodeConfig(base, changedShortId));
        assertFalse(TunnelResiliencePolicy.isSameEffectiveNodeConfig(base, changedSni));
        assertFalse(TunnelResiliencePolicy.isSameEffectiveNodeConfig(base, changedPort));
        assertFalse(TunnelResiliencePolicy.isSameEffectiveNodeConfig(base, changedSpiderX));

        assertNotNull(TunnelResiliencePolicy.findMatchingWireConfig(Collections.singletonList(renamed), base));
        assertNull(TunnelResiliencePolicy.findMatchingWireConfig(Collections.singletonList(changedShortId), base));

        Set<String> unchanged = TunnelResiliencePolicy.findAddedOrModifiedNodeIds(
                Collections.singletonList(base),
                Collections.singletonList(renamed)
        );
        assertTrue(unchanged.isEmpty());

        Set<String> modified = TunnelResiliencePolicy.findAddedOrModifiedNodeIds(
                Collections.singletonList(base),
                Arrays.asList(renamed, changedShortId, added)
        );
        assertEquals(2, modified.size());
        assertTrue(modified.contains(changedShortId.getId()));
        assertTrue(modified.contains(added.getId()));
    }
}
