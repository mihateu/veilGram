package org.telegram.vpnbypass.core.lifecycle;

import org.junit.Test;
import org.telegram.vpnbypass.core.lifecycle.BypassLifecycleStateMachine.RoutingDirective;
import org.telegram.vpnbypass.core.lifecycle.BypassLifecycleStateMachine.RoutingMode;
import org.telegram.vpnbypass.core.lifecycle.BypassLifecycleStateMachine.State;
import org.telegram.vpnbypass.core.model.OutboundNode;
import org.telegram.vpnbypass.core.security.SessionCredentials;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class BypassLifecycleStateMachineTest {

    private static OutboundNode makeNode() {
        return OutboundNode.builder()
                .displayName("EU-Node")
                .protocol(OutboundNode.Protocol.VLESS)
                .transport(OutboundNode.Transport.TCP)
                .security(OutboundNode.Security.TLS)
                .host("203.0.113.10")
                .port(443)
                .credential("550e8400-e29b-41d4-a716-446655440000")
                .build();
    }

    @Test
    public void enableWarmingUpAndTunnelReady_failClosedNeverDirectWhileEnabled() {
        BypassLifecycleStateMachine sm = new BypassLifecycleStateMachine();
        assertEquals(State.DISABLED, sm.getState());
        assertFalse(sm.isEnabled());
        assertFalse(sm.shouldRunXrayCore());
        assertFalse(sm.shouldRunNotificationsService());
        assertEquals(RoutingMode.DIRECT, sm.getRoutingDirective().mode);

        sm.onEnableChanged(true, 1000L);
        assertEquals(State.WARMING_UP, sm.getState());
        assertTrue(sm.isEnabled());
        assertTrue(sm.shouldRunXrayCore());
        assertFalse(sm.shouldRunNotificationsService());

        RoutingDirective warmingDir = sm.getRoutingDirective();
        assertEquals(RoutingMode.FAIL_CLOSED_DISCARD, warmingDir.mode);
        assertEquals("127.0.0.1", warmingDir.host);
        assertEquals(9, warmingDir.socksPort);
        assertNull(warmingDir.credentials);

        SessionCredentials creds = SessionCredentials.generate(10808, 10809);
        sm.onTunnelReady(creds, makeNode(), 55L);
        assertEquals(State.ACTIVE_TUNNEL, sm.getState());
        assertTrue(sm.shouldRunXrayCore());
        assertFalse(sm.shouldRunNotificationsService());

        RoutingDirective activeDir = sm.getRoutingDirective();
        assertEquals(RoutingMode.LOCAL_SOCKS5, activeDir.mode);
        assertEquals("127.0.0.1", activeDir.host);
        assertEquals(10808, activeDir.socksPort);
        assertEquals(creds, activeDir.credentials);

        sm.onEnableChanged(false, 2000L);
        assertEquals(State.DISABLED, sm.getState());
        assertFalse(sm.isEnabled());
        assertFalse(sm.shouldRunXrayCore());
        assertEquals(RoutingMode.DIRECT, sm.getRoutingDirective().mode);
    }

    @Test
    public void allNodesFailed_entersErrorNoTelegramNodes_failClosedDiscard() {
        BypassLifecycleStateMachine sm = new BypassLifecycleStateMachine();
        sm.onEnableChanged(true, 1000L);
        sm.onAllNodesFailedTelegramCheck();

        assertEquals(State.ERROR_NO_TELEGRAM_NODES, sm.getState());
        assertTrue(sm.isEnabled());
        assertFalse(sm.shouldRunXrayCore());
        assertFalse(sm.shouldRunNotificationsService());

        RoutingDirective dir = sm.getRoutingDirective();
        assertEquals(RoutingMode.FAIL_CLOSED_DISCARD, dir.mode);
        assertEquals("127.0.0.1", dir.host);
        assertEquals(9, dir.socksPort);
        assertNull(dir.credentials);

        // Manual retry while already enabled transitions back to WARMING_UP
        sm.onEnableChanged(true, 5000L);
        assertEquals(State.WARMING_UP, sm.getState());
        assertEquals(RoutingMode.FAIL_CLOSED_DISCARD, sm.getRoutingDirective().mode);
        assertTrue(sm.shouldRunXrayCore());
    }

    @Test
    public void onRetryRequested_recoversFromErrorNoTelegramNodesAndSleepingToWarmingUp() {
        BypassLifecycleStateMachine sm = new BypassLifecycleStateMachine();
        // No-op while DISABLED
        sm.onRetryRequested(1000L);
        assertEquals(State.DISABLED, sm.getState());
        assertFalse(sm.shouldRunXrayCore());

        sm.onEnableChanged(true, 1000L);
        sm.onAllNodesFailedTelegramCheck();
        assertEquals(State.ERROR_NO_TELEGRAM_NODES, sm.getState());
        assertFalse(sm.shouldRunXrayCore());

        sm.onRetryRequested(2000L);
        assertEquals(State.WARMING_UP, sm.getState());
        assertTrue(sm.shouldRunXrayCore());
        assertEquals(RoutingMode.FAIL_CLOSED_DISCARD, sm.getRoutingDirective().mode);

        // Also recovers from SLEEPING_CLOUD_PUSH
        sm.onPushStatusUpdated(true, "FCM_OK", 2000L);
        sm.onTunnelReady(SessionCredentials.generate(10808, 0), makeNode(), 30L);
        sm.onAppVisibilityChanged(false, false, 3000L);
        sm.onCheckIdleSleep(3000L + BypassLifecycleStateMachine.IDLE_SLEEP_DELAY_MS);
        assertEquals(State.SLEEPING_CLOUD_PUSH, sm.getState());
        assertFalse(sm.shouldRunXrayCore());

        sm.onRetryRequested(100_000L);
        assertEquals(State.WARMING_UP, sm.getState());
        assertTrue(sm.shouldRunXrayCore());
        sm.onTunnelReady(SessionCredentials.generate(10809, 0), makeNode(), 25L);
        assertEquals(100_000L + BypassLifecycleStateMachine.IDLE_SLEEP_DELAY_MS, sm.getSleepDeadlineMs());

        // No-op when REVOKED
        sm.onSubscriptionRevoked();
        sm.onRetryRequested(110_000L);
        assertEquals(State.REVOKED, sm.getState());
        assertFalse(sm.shouldRunXrayCore());
    }

    @Test
    public void healthyCloudPush_sleepsAfter60sIdle_andWakesOnPushOrVisibilityOrCallOrTransfer() {
        BypassLifecycleStateMachine sm = new BypassLifecycleStateMachine();
        sm.onEnableChanged(true, 1000L);
        sm.onPushStatusUpdated(true, "FCM_REGISTERED", 1000L);
        sm.onTunnelReady(SessionCredentials.generate(10808, 0), makeNode(), 42L);
        sm.onAppVisibilityChanged(true, true, 1000L);

        // Background + screen off starts 60s countdown
        sm.onAppVisibilityChanged(false, false, 10_000L);
        assertEquals(70_000L, sm.getSleepDeadlineMs());

        // Active call cancels countdown
        sm.onCallCountChanged(1, 30_000L);
        assertEquals(-1L, sm.getSleepDeadlineMs());
        sm.onCheckIdleSleep(100_000L);
        assertEquals(State.ACTIVE_TUNNEL, sm.getState());

        // End call, active transfer still blocks sleep
        sm.onActiveTransfersChanged(2, 101_000L);
        sm.onCallCountChanged(0, 102_000L);
        assertEquals(-1L, sm.getSleepDeadlineMs());

        // End transfers -> 60s countdown starts at 110_000L
        sm.onActiveTransfersChanged(0, 110_000L);
        assertEquals(170_000L, sm.getSleepDeadlineMs());

        sm.onCheckIdleSleep(169_999L);
        assertEquals(State.ACTIVE_TUNNEL, sm.getState());

        sm.onCheckIdleSleep(170_000L);
        assertEquals(State.SLEEPING_CLOUD_PUSH, sm.getState());
        assertTrue(sm.isEnabled());
        assertFalse(sm.shouldRunXrayCore());
        assertFalse(sm.shouldRunNotificationsService());
        assertEquals(RoutingMode.FAIL_CLOSED_DISCARD, sm.getRoutingDirective().mode);
        assertEquals(9, sm.getRoutingDirective().socksPort);

        // Push wakeup moves immediately to WARMING_UP -> ACTIVE_TUNNEL
        sm.onPushWakeupReceived(180_000L);
        assertEquals(State.WARMING_UP, sm.getState());
        assertTrue(sm.shouldRunXrayCore());
        assertEquals(RoutingMode.FAIL_CLOSED_DISCARD, sm.getRoutingDirective().mode);

        sm.onTunnelReady(SessionCredentials.generate(10810, 0), makeNode(), 40L);
        assertEquals(State.ACTIVE_TUNNEL, sm.getState());
        assertEquals(RoutingMode.LOCAL_SOCKS5, sm.getRoutingDirective().mode);

        // Sleep again, then wake via screenOn/foreground
        sm.onCheckIdleSleep(240_000L);
        assertEquals(State.SLEEPING_CLOUD_PUSH, sm.getState());
        sm.onAppVisibilityChanged(false, true, 250_000L);
        assertEquals(State.WARMING_UP, sm.getState());
        assertTrue(sm.shouldRunXrayCore());
    }

    @Test
    public void failedHuaweiOrFirebasePush_usesActiveKeepaliveInsteadOfSleepingCloudPush() {
        String[] failedStatuses = new String[]{"__HUAWEI_FAILED__", "__FIREBASE_FAILED__"};
        for (String status : failedStatuses) {
            BypassLifecycleStateMachine sm = new BypassLifecycleStateMachine();
            sm.onEnableChanged(true, 1000L);
            sm.onTunnelReady(SessionCredentials.generate(10808, 0), makeNode(), 50L);
            // Even if cloudPushHealthy boolean were stale true, failed sentinel forces keepalive
            sm.onPushStatusUpdated(true, status, 2000L);
            sm.onAppVisibilityChanged(false, false, 10_000L);

            sm.onCheckIdleSleep(70_000L);
            assertEquals("Expected ACTIVE_KEEPALIVE for " + status, State.ACTIVE_KEEPALIVE, sm.getState());
            assertTrue(sm.shouldRunXrayCore());
            assertTrue(sm.shouldRunNotificationsService());
            assertEquals(RoutingMode.LOCAL_SOCKS5, sm.getRoutingDirective().mode);

            // Returning to foreground moves back to ACTIVE_TUNNEL
            sm.onAppVisibilityChanged(true, true, 80_000L);
            assertEquals(State.ACTIVE_TUNNEL, sm.getState());
            assertTrue(sm.shouldRunXrayCore());
            assertFalse(sm.shouldRunNotificationsService());
        }

        // Also when cloudPushHealthy == false with arbitrary raw status
        BypassLifecycleStateMachine unhealthySm = new BypassLifecycleStateMachine();
        unhealthySm.onEnableChanged(true, 1000L);
        unhealthySm.onTunnelReady(SessionCredentials.generate(10808, 0), makeNode(), 50L);
        unhealthySm.onPushStatusUpdated(false, "NO_GMS", 2000L);
        unhealthySm.onAppVisibilityChanged(false, false, 10_000L);
        unhealthySm.onCheckIdleSleep(70_000L);
        assertEquals(State.ACTIVE_KEEPALIVE, unhealthySm.getState());
        assertTrue(unhealthySm.shouldRunXrayCore());
        assertTrue(unhealthySm.shouldRunNotificationsService());
    }

    @Test
    public void subscriptionRevoked_clearsCredentialsWipesVaultAndRevertsToDirect() {
        BypassLifecycleStateMachine sm = new BypassLifecycleStateMachine();
        sm.onEnableChanged(true, 1000L);
        SessionCredentials creds = SessionCredentials.generate(10808, 10809);
        sm.onTunnelReady(creds, makeNode(), 45L);
        assertEquals(RoutingMode.LOCAL_SOCKS5, sm.getRoutingDirective().mode);

        sm.onSubscriptionRevoked();
        assertEquals(State.REVOKED, sm.getState());
        assertFalse(sm.isEnabled());
        assertFalse(sm.shouldRunXrayCore());
        assertFalse(sm.shouldRunNotificationsService());

        RoutingDirective revokedDir = sm.getRoutingDirective();
        assertEquals(RoutingMode.DIRECT, revokedDir.mode);
        assertNull(revokedDir.credentials);

        assertTrue(sm.consumeVaultWipeRequested());
        assertFalse(sm.consumeVaultWipeRequested());

        // Stale callbacks while REVOKED do not re-activate tunnel
        sm.onTunnelReady(creds, makeNode(), 30L);
        assertEquals(State.REVOKED, sm.getState());
        assertEquals(RoutingMode.DIRECT, sm.getRoutingDirective().mode);
    }

    @Test
    public void backgroundEnableAfterLongDisable_waitsFull60sBeforeSleeping() {
        BypassLifecycleStateMachine sm = new BypassLifecycleStateMachine();
        sm.onPushStatusUpdated(true, "FCM_OK", 1000L);
        sm.onAppVisibilityChanged(false, false, 1000L);

        // Disabled for >60s while backgrounded, then re-enabled at 100_000L
        sm.onEnableChanged(false, 2000L);
        sm.onEnableChanged(true, 100_000L);
        assertEquals(State.WARMING_UP, sm.getState());

        sm.onTunnelReady(SessionCredentials.generate(10808, 0), makeNode(), 40L);
        assertEquals(State.ACTIVE_TUNNEL, sm.getState());
        assertEquals(160_000L, sm.getSleepDeadlineMs());

        // Must NOT immediately sleep at 100_001L or 159_999L
        sm.onCheckIdleSleep(100_001L);
        assertEquals(State.ACTIVE_TUNNEL, sm.getState());
        sm.onCheckIdleSleep(159_999L);
        assertEquals(State.ACTIVE_TUNNEL, sm.getState());

        // Sleeps only at full 60s window from enable time
        sm.onCheckIdleSleep(160_000L);
        assertEquals(State.SLEEPING_CLOUD_PUSH, sm.getState());
    }

    @Test
    public void backgroundOnTunnelReadyWithFailedHuaweiPush_keepsActiveKeepaliveAndNotificationsService() {
        BypassLifecycleStateMachine sm = new BypassLifecycleStateMachine();
        sm.onEnableChanged(true, 1000L);
        sm.onPushStatusUpdated(false, "__HUAWEI_FAILED__", 1000L);
        sm.onAppVisibilityChanged(false, false, 2000L);

        // Initial tunnel ready while backgrounded with failed Huawei push -> enters ACTIVE_KEEPALIVE directly
        sm.onTunnelReady(SessionCredentials.generate(10808, 0), makeNode(), 50L);
        assertEquals(State.ACTIVE_KEEPALIVE, sm.getState());
        assertTrue(sm.shouldRunXrayCore());
        assertTrue(sm.shouldRunNotificationsService());
        assertEquals(RoutingMode.LOCAL_SOCKS5, sm.getRoutingDirective().mode);

        // Background node failover (another onTunnelReady) preserves ACTIVE_KEEPALIVE & NotificationsService
        sm.onTunnelReady(SessionCredentials.generate(10810, 0), makeNode(), 35L);
        assertEquals(State.ACTIVE_KEEPALIVE, sm.getState());
        assertTrue(sm.shouldRunXrayCore());
        assertTrue(sm.shouldRunNotificationsService());
        assertEquals(10810, sm.getRoutingDirective().socksPort);
    }

    @Test
    public void errorNoTelegramNodes_recoversOnWakeFromIdlePushOrShouldAttemptErrorRecovery() {
        BypassLifecycleStateMachine sm = new BypassLifecycleStateMachine();
        assertFalse(sm.shouldAttemptErrorRecovery());

        sm.onEnableChanged(true, 1000L);
        sm.onPushStatusUpdated(true, "FCM_OK", 1000L);
        sm.onAppVisibilityChanged(false, false, 1000L);
        sm.onAllNodesFailedTelegramCheck();
        assertEquals(State.ERROR_NO_TELEGRAM_NODES, sm.getState());

        // Idle + healthy push: should NOT auto-poll error recovery
        assertFalse(sm.shouldAttemptErrorRecovery());

        // Idle + failed push: SHOULD allow error recovery
        sm.onPushStatusUpdated(false, "__FIREBASE_FAILED__", 1500L);
        assertTrue(sm.shouldAttemptErrorRecovery());
        sm.onPushStatusUpdated(true, "FCM_OK", 1600L);
        assertFalse(sm.shouldAttemptErrorRecovery());

        // Waking from idle to foreground transitions ERROR_NO_TELEGRAM_NODES -> WARMING_UP
        sm.onAppVisibilityChanged(true, true, 2000L);
        assertEquals(State.WARMING_UP, sm.getState());
        assertTrue(sm.shouldRunXrayCore());
        assertFalse(sm.shouldAttemptErrorRecovery());

        // Foreground error allows periodic recovery; push wakeup while idle also recovers
        sm.onAllNodesFailedTelegramCheck();
        assertEquals(State.ERROR_NO_TELEGRAM_NODES, sm.getState());
        assertTrue(sm.shouldAttemptErrorRecovery());

        // Already foregrounded transfer change should not spuriously reset without idle->active transition
        sm.onActiveTransfersChanged(1, 2500L);
        assertEquals(State.ERROR_NO_TELEGRAM_NODES, sm.getState());
        sm.onActiveTransfersChanged(0, 2600L);
        sm.onAppVisibilityChanged(false, false, 3000L);
        assertFalse(sm.shouldAttemptErrorRecovery());

        sm.onPushWakeupReceived(4000L);
        assertEquals(State.WARMING_UP, sm.getState());
        assertTrue(sm.shouldRunXrayCore());
    }
}
