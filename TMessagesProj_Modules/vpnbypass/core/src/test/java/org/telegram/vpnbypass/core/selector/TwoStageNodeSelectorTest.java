package org.telegram.vpnbypass.core.selector;

import org.junit.Test;
import org.telegram.vpnbypass.core.model.OutboundNode;
import org.telegram.vpnbypass.core.selector.TwoStageNodeSelector.MultiCandidateVerifier;
import org.telegram.vpnbypass.core.selector.TwoStageNodeSelector.SelectionOutcome;
import org.telegram.vpnbypass.core.selector.TwoStageNodeSelector.TcpRttProber;
import org.telegram.vpnbypass.core.selector.TwoStageNodeSelector.TunnelCheckResult;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class TwoStageNodeSelectorTest {

    private static OutboundNode makeNode(String name, String host, int port, boolean udpCapable) {
        return OutboundNode.builder()
                .displayName(name)
                .protocol(OutboundNode.Protocol.VLESS)
                .transport(OutboundNode.Transport.TCP)
                .security(OutboundNode.Security.TLS)
                .host(host)
                .port(port)
                .credential("550e8400-e29b-41d4-a716-446655440000")
                .udpCapable(udpCapable)
                .build();
    }

    @Test
    public void selectBestNode_filtersFastRussianNodesViaPhase2AndCachesNegativeFor6Hours() {
        List<OutboundNode> ruNodes = new ArrayList<>();
        for (int i = 1; i <= 5; i++) {
            ruNodes.add(makeNode("RU-" + i, "198.51.100." + i, 443, true));
        }
        OutboundNode eu1 = makeNode("EU-1", "203.0.113.10", 443, true);
        OutboundNode eu2 = makeNode("EU-2", "203.0.113.20", 443, true);

        List<OutboundNode> allNodes = new ArrayList<>(ruNodes);
        allNodes.add(eu1);
        allNodes.add(eu2);

        final Set<String> tcpProbedIds = Collections.synchronizedSet(new HashSet<String>());
        TcpRttProber tcpProber = new TcpRttProber() {
            @Override
            public long measureRttMs(OutboundNode node, int timeoutMs) {
                tcpProbedIds.add(node.getId());
                if (node.getDisplayName().startsWith("RU-")) {
                    return 5L;
                }
                if (node.equals(eu1)) {
                    return 50L;
                }
                return 70L;
            }
        };

        MultiCandidateVerifier verifier = new MultiCandidateVerifier() {
            @Override
            public Map<String, TunnelCheckResult> verifyCandidates(List<OutboundNode> topCandidates, int timeoutMs) {
                Map<String, TunnelCheckResult> map = new HashMap<>();
                for (OutboundNode node : topCandidates) {
                    if (node.getDisplayName().startsWith("RU-")) {
                        map.put(node.getId(), new TunnelCheckResult(-1L, false));
                    } else if (node.equals(eu1)) {
                        map.put(node.getId(), new TunnelCheckResult(85L, true));
                    } else {
                        map.put(node.getId(), new TunnelCheckResult(110L, true));
                    }
                }
                return map;
            }
        };

        TwoStageNodeSelector selector = new TwoStageNodeSelector(tcpProber, verifier);
        long t0 = 1_000_000L;

        SelectionOutcome first = selector.selectBestNode(allNodes, "wifi:home", null, null, false, t0);
        assertEquals(eu1, first.selectedNode);
        assertEquals(85L, first.mtprotoRttMs);
        assertTrue(first.udpRelayOk);
        assertFalse(first.switchedFromCurrent);
        assertEquals(5, first.newlyBlockedNodeIds.size());
        for (OutboundNode ru : ruNodes) {
            assertTrue(first.newlyBlockedNodeIds.contains(ru.getId()));
        }

        // Within 6h on same network: RU nodes must be skipped before TCP probe
        tcpProbedIds.clear();
        long almostSixHours = t0 + (6L * 3600L * 1000L) - 1000L;
        SelectionOutcome second = selector.selectBestNode(allNodes, "wifi:home", null, null, false, almostSixHours);
        assertEquals(eu1, second.selectedNode);
        assertEquals(2, tcpProbedIds.size());
        assertTrue(tcpProbedIds.contains(eu1.getId()));
        assertTrue(tcpProbedIds.contains(eu2.getId()));
        assertTrue(second.newlyBlockedNodeIds.isEmpty());

        // Different networkKey must NOT share the negative cache
        tcpProbedIds.clear();
        SelectionOutcome otherNet = selector.selectBestNode(allNodes, "cell:310260", null, null, false, almostSixHours);
        assertEquals(eu1, otherNet.selectedNode);
        assertEquals(7, tcpProbedIds.size());
        assertEquals(5, otherNet.newlyBlockedNodeIds.size());

        // After 6h TTL expires on wifi:home, RU nodes are probed again
        tcpProbedIds.clear();
        long afterSixHours = t0 + (6L * 3600L * 1000L);
        SelectionOutcome expired = selector.selectBestNode(allNodes, "wifi:home", null, null, false, afterSixHours);
        assertEquals(eu1, expired.selectedNode);
        assertEquals(7, tcpProbedIds.size());
    }

    @Test
    public void selectBestNode_prefersUdpCapableWithin20Ms() {
        final OutboundNode fastTcpOnly = makeNode("Fast-TCP", "203.0.113.1", 443, false);
        final OutboundNode udpWithin20 = makeNode("UDP-70", "203.0.113.2", 443, true);
        final OutboundNode udpOutside20 = makeNode("UDP-71", "203.0.113.3", 443, true);

        TcpRttProber tcpProber = new TcpRttProber() {
            @Override
            public long measureRttMs(OutboundNode node, int timeoutMs) {
                return 20L;
            }
        };

        MultiCandidateVerifier verifierWithin = new MultiCandidateVerifier() {
            @Override
            public Map<String, TunnelCheckResult> verifyCandidates(List<OutboundNode> topCandidates, int timeoutMs) {
                Map<String, TunnelCheckResult> map = new HashMap<>();
                map.put(fastTcpOnly.getId(), new TunnelCheckResult(50L, false));
                map.put(udpWithin20.getId(), new TunnelCheckResult(70L, true));
                return map;
            }
        };

        TwoStageNodeSelector selectorWithin = new TwoStageNodeSelector(tcpProber, verifierWithin);
        SelectionOutcome outWithin = selectorWithin.selectBestNode(
                Arrays.asList(fastTcpOnly, udpWithin20), "wifi:a", null, null, false, 1000L);
        assertEquals(udpWithin20, outWithin.selectedNode);
        assertEquals(70L, outWithin.mtprotoRttMs);
        assertTrue(outWithin.udpRelayOk);

        MultiCandidateVerifier verifierOutside = new MultiCandidateVerifier() {
            @Override
            public Map<String, TunnelCheckResult> verifyCandidates(List<OutboundNode> topCandidates, int timeoutMs) {
                Map<String, TunnelCheckResult> map = new HashMap<>();
                map.put(fastTcpOnly.getId(), new TunnelCheckResult(50L, false));
                map.put(udpOutside20.getId(), new TunnelCheckResult(71L, true));
                return map;
            }
        };

        TwoStageNodeSelector selectorOutside = new TwoStageNodeSelector(tcpProber, verifierOutside);
        SelectionOutcome outOutside = selectorOutside.selectBestNode(
                Arrays.asList(fastTcpOnly, udpOutside20), "wifi:a", null, null, false, 1000L);
        assertEquals(fastTcpOnly, outOutside.selectedNode);
        assertEquals(50L, outOutside.mtprotoRttMs);
        assertFalse(outOutside.udpRelayOk);
    }

    @Test
    public void selectBestNode_hysteresisRequiresOver25PercentAndAtLeast40Ms() {
        final OutboundNode current = makeNode("Current", "203.0.113.1", 443, true);
        final OutboundNode challenger = makeNode("Challenger", "203.0.113.2", 443, true);

        TcpRttProber tcpProber = new TcpRttProber() {
            @Override
            public long measureRttMs(OutboundNode node, int timeoutMs) {
                return 30L;
            }
        };

        // 100ms -> 70ms: 30% improvement, but only 30ms (< 40ms) => MUST NOT switch
        TwoStageNodeSelector selectorSmallDelta = new TwoStageNodeSelector(tcpProber, new MultiCandidateVerifier() {
            @Override
            public Map<String, TunnelCheckResult> verifyCandidates(List<OutboundNode> topCandidates, int timeoutMs) {
                Map<String, TunnelCheckResult> map = new HashMap<>();
                map.put(current.getId(), new TunnelCheckResult(100L, true));
                map.put(challenger.getId(), new TunnelCheckResult(70L, true));
                return map;
            }
        });
        SelectionOutcome staySmallDelta = selectorSmallDelta.selectBestNode(
                Arrays.asList(current, challenger), "wifi:h", current, 100L, false, 1000L);
        assertEquals(current, staySmallDelta.selectedNode);
        assertFalse(staySmallDelta.switchedFromCurrent);

        // 200ms -> 155ms: 45ms (>= 40ms), but only 22.5% (< 25%) => MUST NOT switch
        TwoStageNodeSelector selectorSmallPct = new TwoStageNodeSelector(tcpProber, new MultiCandidateVerifier() {
            @Override
            public Map<String, TunnelCheckResult> verifyCandidates(List<OutboundNode> topCandidates, int timeoutMs) {
                Map<String, TunnelCheckResult> map = new HashMap<>();
                map.put(current.getId(), new TunnelCheckResult(200L, true));
                map.put(challenger.getId(), new TunnelCheckResult(155L, true));
                return map;
            }
        });
        SelectionOutcome staySmallPct = selectorSmallPct.selectBestNode(
                Arrays.asList(current, challenger), "wifi:h", current, 200L, false, 1000L);
        assertEquals(current, staySmallPct.selectedNode);
        assertFalse(staySmallPct.switchedFromCurrent);

        // 200ms -> 150ms: 50ms (>= 40ms) AND 25% (<= 0.75 * 200) => MUST switch
        TwoStageNodeSelector selectorSwitches = new TwoStageNodeSelector(tcpProber, new MultiCandidateVerifier() {
            @Override
            public Map<String, TunnelCheckResult> verifyCandidates(List<OutboundNode> topCandidates, int timeoutMs) {
                Map<String, TunnelCheckResult> map = new HashMap<>();
                map.put(current.getId(), new TunnelCheckResult(200L, true));
                map.put(challenger.getId(), new TunnelCheckResult(150L, true));
                return map;
            }
        });
        SelectionOutcome switched = selectorSwitches.selectBestNode(
                Arrays.asList(current, challenger), "wifi:h", current, 200L, false, 1000L);
        assertEquals(challenger, switched.selectedNode);
        assertTrue(switched.switchedFromCurrent);
        assertEquals(150L, switched.mtprotoRttMs);
    }

    @Test
    public void selectBestNode_activeCallFreezesHealthyNodeEvenWhenMuchFasterNodeExists() {
        final OutboundNode current = makeNode("Call-Current", "203.0.113.1", 443, true);
        final OutboundNode muchFaster = makeNode("Faster", "203.0.113.2", 443, true);

        TwoStageNodeSelector selector = new TwoStageNodeSelector(
                new TcpRttProber() {
                    @Override
                    public long measureRttMs(OutboundNode node, int timeoutMs) {
                        return 10L;
                    }
                },
                new MultiCandidateVerifier() {
                    @Override
                    public Map<String, TunnelCheckResult> verifyCandidates(List<OutboundNode> topCandidates, int timeoutMs) {
                        Map<String, TunnelCheckResult> map = new HashMap<>();
                        map.put(current.getId(), new TunnelCheckResult(300L, true));
                        map.put(muchFaster.getId(), new TunnelCheckResult(20L, true));
                        return map;
                    }
                }
        );

        SelectionOutcome frozen = selector.selectBestNode(
                Arrays.asList(current, muchFaster), "wifi:call", current, 300L, true, 1000L);
        assertEquals(current, frozen.selectedNode);
        assertFalse(frozen.switchedFromCurrent);
        assertEquals(300L, frozen.mtprotoRttMs);

        // If current node is dead (null / -1 RTT) during call, still pick a working node
        SelectionOutcome recovered = selector.selectBestNode(
                Arrays.asList(current, muchFaster), "wifi:call", current, -1L, true, 1000L);
        assertEquals(muchFaster, recovered.selectedNode);
        assertTrue(recovered.switchedFromCurrent);
    }

    @Test
    public void selectBestNode_allFailPhase2_returnsNullAndManualCacheResetAllowsImmediateRecovery() {
        final OutboundNode n1 = makeNode("Node-1", "203.0.113.1", 443, true);
        final OutboundNode n2 = makeNode("Node-2", "203.0.113.2", 443, true);
        final boolean[] ispOutage = new boolean[]{true};

        TcpRttProber tcpProber = new TcpRttProber() {
            @Override
            public long measureRttMs(OutboundNode node, int timeoutMs) {
                return 25L;
            }
        };

        MultiCandidateVerifier verifier = new MultiCandidateVerifier() {
            @Override
            public Map<String, TunnelCheckResult> verifyCandidates(List<OutboundNode> topCandidates, int timeoutMs) {
                Map<String, TunnelCheckResult> map = new HashMap<>();
                for (OutboundNode n : topCandidates) {
                    if (ispOutage[0]) {
                        map.put(n.getId(), new TunnelCheckResult(-1L, false));
                    } else {
                        map.put(n.getId(), new TunnelCheckResult(65L, true));
                    }
                }
                return map;
            }
        };

        TwoStageNodeSelector selector = new TwoStageNodeSelector(tcpProber, verifier);
        SelectionOutcome failed = selector.selectBestNode(Arrays.asList(n1, n2), "wifi:outage", null, null, false, 10_000L);
        assertNull(failed.selectedNode);
        assertEquals(2, failed.newlyBlockedNodeIds.size());

        // ISP recovers, but without cache reset all nodes remain blocked
        ispOutage[0] = false;
        SelectionOutcome stillBlocked = selector.selectBestNode(Arrays.asList(n1, n2), "wifi:outage", null, null, false, 15_000L);
        assertNull(stillBlocked.selectedNode);

        // Manual retry clears cache for the network -> immediate recovery
        selector.clearNegativeCacheForNetwork("wifi:outage");
        SelectionOutcome recovered = selector.selectBestNode(Arrays.asList(n1, n2), "wifi:outage", null, null, false, 16_000L);
        assertNotNull(recovered.selectedNode);
        assertEquals(65L, recovered.mtprotoRttMs);
    }

    @Test
    public void selectBestNode_phase1UsesBoundedPoolMax8ThreadsAndTop6() {
        List<OutboundNode> manyNodes = new ArrayList<>();
        for (int i = 0; i < 24; i++) {
            manyNodes.add(makeNode("N-" + i, "203.0.113." + (i + 1), 443, true));
        }

        final AtomicInteger activeThreads = new AtomicInteger(0);
        final AtomicInteger maxObservedThreads = new AtomicInteger(0);

        TcpRttProber slowProber = new TcpRttProber() {
            @Override
            public long measureRttMs(OutboundNode node, int timeoutMs) {
                int current = activeThreads.incrementAndGet();
                while (true) {
                    int prev = maxObservedThreads.get();
                    if (current <= prev || maxObservedThreads.compareAndSet(prev, current)) {
                        break;
                    }
                }
                try {
                    Thread.sleep(25L);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return -1L;
                } finally {
                    activeThreads.decrementAndGet();
                }
                return 30L;
            }
        };

        final List<OutboundNode> seenInPhase2 = new ArrayList<>();
        TwoStageNodeSelector selector = new TwoStageNodeSelector(slowProber, new MultiCandidateVerifier() {
            @Override
            public Map<String, TunnelCheckResult> verifyCandidates(List<OutboundNode> topCandidates, int timeoutMs) {
                seenInPhase2.addAll(topCandidates);
                Map<String, TunnelCheckResult> map = new HashMap<>();
                for (OutboundNode n : topCandidates) {
                    map.put(n.getId(), new TunnelCheckResult(55L, true));
                }
                return map;
            }
        });

        SelectionOutcome out = selector.selectBestNode(manyNodes, "wifi:pool", null, null, false, 1000L);
        assertNotNull(out.selectedNode);
        assertEquals(6, seenInPhase2.size());
        assertTrue("Expected max concurrent <= 8, was " + maxObservedThreads.get(), maxObservedThreads.get() <= 8);
        assertTrue("Expected concurrent Phase 1 execution (>1), was " + maxObservedThreads.get(), maxObservedThreads.get() > 1);
    }

    @Test
    public void selectBestNode_deadTcpRemovedOrBlockedCurrentActiveNode_failsOverWithoutStaleHysteresis() {
        final OutboundNode current = makeNode("Current", "203.0.113.1", 443, true);
        final OutboundNode backup = makeNode("Backup", "203.0.113.2", 443, true);

        // 1. Current node dies at TCP level in Phase 1 (<= 0): must fail over to Backup even though
        //    cached RTT was 25ms and Backup is 65ms.
        TwoStageNodeSelector tcpDeadSelector = new TwoStageNodeSelector(
                new TcpRttProber() {
                    @Override
                    public long measureRttMs(OutboundNode node, int timeoutMs) {
                        return node.equals(current) ? -1L : 30L;
                    }
                },
                new MultiCandidateVerifier() {
                    @Override
                    public Map<String, TunnelCheckResult> verifyCandidates(List<OutboundNode> topCandidates, int timeoutMs) {
                        Map<String, TunnelCheckResult> map = new HashMap<>();
                        for (OutboundNode n : topCandidates) {
                            map.put(n.getId(), new TunnelCheckResult(65L, true));
                        }
                        return map;
                    }
                }
        );
        SelectionOutcome tcpDeadOutcome = tcpDeadSelector.selectBestNode(
                Arrays.asList(current, backup), "wifi:r1", current, 25L, false, 1000L);
        assertEquals(backup, tcpDeadOutcome.selectedNode);
        assertTrue(tcpDeadOutcome.switchedFromCurrent);
        assertEquals(65L, tcpDeadOutcome.mtprotoRttMs);

        // 2. Current node was removed from allNodes after subscription refresh: must switch to remaining node
        TwoStageNodeSelector removedSelector = new TwoStageNodeSelector(
                new TcpRttProber() {
                    @Override
                    public long measureRttMs(OutboundNode node, int timeoutMs) {
                        return 20L;
                    }
                },
                new MultiCandidateVerifier() {
                    @Override
                    public Map<String, TunnelCheckResult> verifyCandidates(List<OutboundNode> topCandidates, int timeoutMs) {
                        Map<String, TunnelCheckResult> map = new HashMap<>();
                        for (OutboundNode n : topCandidates) {
                            map.put(n.getId(), new TunnelCheckResult(65L, true));
                        }
                        return map;
                    }
                }
        );
        SelectionOutcome removedOutcome = removedSelector.selectBestNode(
                Collections.singletonList(backup), "wifi:r1", current, 25L, false, 1000L);
        assertEquals(backup, removedOutcome.selectedNode);
        assertTrue(removedOutcome.switchedFromCurrent);

        // 3. All nodes (including currentActiveNode) are blocked in negative cache -> must return null
        TwoStageNodeSelector allBlockedSelector = new TwoStageNodeSelector(
                new TcpRttProber() {
                    @Override
                    public long measureRttMs(OutboundNode node, int timeoutMs) {
                        return 20L;
                    }
                },
                new MultiCandidateVerifier() {
                    @Override
                    public Map<String, TunnelCheckResult> verifyCandidates(List<OutboundNode> topCandidates, int timeoutMs) {
                        Map<String, TunnelCheckResult> map = new HashMap<>();
                        for (OutboundNode n : topCandidates) {
                            map.put(n.getId(), new TunnelCheckResult(-1L, false));
                        }
                        return map;
                    }
                }
        );
        // First run blocks all nodes on wifi:r1
        SelectionOutcome initialFail = allBlockedSelector.selectBestNode(
                Arrays.asList(current, backup), "wifi:r1", current, 25L, false, 1000L);
        assertNull(initialFail.selectedNode);
        // Second run with stale healthy currentActiveNode passed by caller: eligibleNodes is empty -> must still return null
        SelectionOutcome allBlockedOutcome = allBlockedSelector.selectBestNode(
                Arrays.asList(current, backup), "wifi:r1", current, 25L, false, 2000L);
        assertNull(allBlockedOutcome.selectedNode);
    }

    @Test
    public void isBlockedForTelegram_reflectsNegativeCacheAndTtlExpiry() {
        final OutboundNode n1 = makeNode("Blocked-Node", "203.0.113.10", 443, true);
        final OutboundNode n2 = makeNode("Healthy-Node", "203.0.113.11", 443, true);

        TwoStageNodeSelector selector = new TwoStageNodeSelector(
                new TcpRttProber() {
                    @Override
                    public long measureRttMs(OutboundNode node, int timeoutMs) {
                        return 15L;
                    }
                },
                new MultiCandidateVerifier() {
                    @Override
                    public Map<String, TunnelCheckResult> verifyCandidates(List<OutboundNode> topCandidates, int timeoutMs) {
                        Map<String, TunnelCheckResult> map = new HashMap<>();
                        map.put(n1.getId(), new TunnelCheckResult(-1L, false));
                        map.put(n2.getId(), new TunnelCheckResult(40L, true));
                        return map;
                    }
                }
        );

        assertFalse(selector.isBlockedForTelegram("wifi:test", null, 1000L));
        assertFalse(selector.isBlockedForTelegram("wifi:test", n1.getId(), 1000L));

        selector.selectBestNode(Arrays.asList(n1, n2), "wifi:test", null, null, false, 1000L);

        assertTrue(selector.isBlockedForTelegram("wifi:test", n1.getId(), 2000L));
        assertFalse(selector.isBlockedForTelegram("wifi:test", n2.getId(), 2000L));
        assertFalse(selector.isBlockedForTelegram("cell:test", n1.getId(), 2000L));
        assertFalse(selector.isBlockedForTelegram("wifi:test", n1.getId(), 1000L + TwoStageNodeSelector.NEGATIVE_CACHE_TTL_MS));
    }

    @Test
    public void selectBestNode_stalledPhase1Prober_timesOutAndSelectsHealthyNode() {
        final OutboundNode stalled = makeNode("Stalled-Node", "203.0.113.50", 443, true);
        final OutboundNode healthy = makeNode("Healthy-Node", "203.0.113.51", 443, true);

        TwoStageNodeSelector selector = new TwoStageNodeSelector(
                new TcpRttProber() {
                    @Override
                    public long measureRttMs(OutboundNode node, int timeoutMs) {
                        if (node.getId().equals(stalled.getId())) {
                            try {
                                Thread.sleep(5000L);
                            } catch (InterruptedException ignored) {
                                Thread.currentThread().interrupt();
                            }
                            return 10L;
                        }
                        return 25L;
                    }
                },
                new MultiCandidateVerifier() {
                    @Override
                    public Map<String, TunnelCheckResult> verifyCandidates(List<OutboundNode> topCandidates, int timeoutMs) {
                        Map<String, TunnelCheckResult> map = new HashMap<>();
                        for (OutboundNode n : topCandidates) {
                            map.put(n.getId(), new TunnelCheckResult(50L, true));
                        }
                        return map;
                    }
                },
                50,
                500
        );

        SelectionOutcome outcome = selector.selectBestNode(
                Arrays.asList(stalled, healthy), "wifi:timeout", null, null, false, 1000L);
        assertEquals(healthy, outcome.selectedNode);
    }

    @Test
    public void markNodeBlockedForTelegramAndUnblockNodesAllNetworks_updatesNegativeCache() {
        final OutboundNode n1 = makeNode("N1", "203.0.113.60", 443, true);
        final OutboundNode n2 = makeNode("N2", "203.0.113.61", 443, true);
        final OutboundNode n3 = makeNode("N3", "203.0.113.62", 443, true);

        TwoStageNodeSelector selector = new TwoStageNodeSelector(
                new TcpRttProber() {
                    @Override
                    public long measureRttMs(OutboundNode node, int timeoutMs) {
                        return 10L;
                    }
                },
                new MultiCandidateVerifier() {
                    @Override
                    public Map<String, TunnelCheckResult> verifyCandidates(List<OutboundNode> topCandidates, int timeoutMs) {
                        Map<String, TunnelCheckResult> map = new HashMap<>();
                        for (OutboundNode n : topCandidates) {
                            map.put(n.getId(), new TunnelCheckResult(50L, true));
                        }
                        return map;
                    }
                }
        );

        long t0 = 10_000L;
        selector.markNodeBlockedForTelegram("wifi:a", n1.getId(), t0);
        selector.markNodeBlockedForTelegram("cell:b", n1.getId(), t0);
        selector.markNodeBlockedForTelegram("wifi:a", n2.getId(), t0);
        selector.markNodeBlockedForTelegram("wifi:a", "", t0);
        selector.markNodeBlockedForTelegram("wifi:a", null, t0);

        assertTrue(selector.isBlockedForTelegram("wifi:a", n1.getId(), t0 + 1000L));
        assertTrue(selector.isBlockedForTelegram("cell:b", n1.getId(), t0 + 1000L));
        assertTrue(selector.isBlockedForTelegram("wifi:a", n2.getId(), t0 + 1000L));
        assertFalse(selector.isBlockedForTelegram("wifi:a", n3.getId(), t0 + 1000L));

        selector.unblockNodesAllNetworks(Collections.singletonList(n1.getId()));

        assertFalse(selector.isBlockedForTelegram("wifi:a", n1.getId(), t0 + 1000L));
        assertFalse(selector.isBlockedForTelegram("cell:b", n1.getId(), t0 + 1000L));
        assertTrue(selector.isBlockedForTelegram("wifi:a", n2.getId(), t0 + 1000L));
    }
}
