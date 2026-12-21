package org.telegram.vpnbypass.core.selector;

import org.telegram.vpnbypass.core.model.OutboundNode;
import org.telegram.vpnbypass.core.util.SafeLogger;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Two-stage Telegram DC-aware proxy node selector.
 *
 * <p>Phase 1 probes TCP/HTTP RTT concurrently across eligible candidates (max 8 threads)
 * and retains up to the 6 lowest-RTT nodes. Phase 2 verifies real Telegram MTProto
 * reachability and UDP relay support through each Phase 1 candidate, placing failed
 * nodes into a 6-hour per-network negative cache ({@code blocked_for_tg}).</p>
 */
public final class TwoStageNodeSelector {

    private static final String TAG = "TwoStageNodeSelector";

    public static final long NEGATIVE_CACHE_TTL_MS = 6L * 3600L * 1000L;
    public static final int PHASE1_TOP_N = 6;
    public static final int MAX_PROBE_THREADS = 8;
    public static final long UDP_PREFERENCE_DELTA_MS = 20L;
    public static final long HYSTERESIS_MIN_IMPROVEMENT_MS = 40L;
    public static final int DEFAULT_TCP_TIMEOUT_MS = 3000;
    public static final int DEFAULT_TUNNEL_TIMEOUT_MS = 5000;

    private static final String DEFAULT_NETWORK_KEY = "default";

    public interface TcpRttProber {
        /**
         * Measures TCP/HTTP round-trip time to the node.
         *
         * @return RTT in milliseconds (&gt; 0), or &lt;= 0 if unreachable
         */
        long measureRttMs(OutboundNode node, int timeoutMs);
    }

    public static final class TunnelCheckResult {
        public final long mtprotoRttMs;
        public final boolean udpRelayOk;

        public TunnelCheckResult(long mtprotoRttMs, boolean udpRelayOk) {
            this.mtprotoRttMs = mtprotoRttMs;
            this.udpRelayOk = udpRelayOk;
        }
    }

    public interface MultiCandidateVerifier {
        /**
         * Verifies Telegram MTProto reachability (and optional UDP relay) for Phase 1 top candidates.
         *
         * @return map keyed by {@link OutboundNode#getId()}
         */
        Map<String, TunnelCheckResult> verifyCandidates(List<OutboundNode> topCandidates, int timeoutMs);
    }

    public static final class SelectionOutcome {
        public final OutboundNode selectedNode;
        public final long mtprotoRttMs;
        public final boolean udpRelayOk;
        public final boolean switchedFromCurrent;
        public final List<String> newlyBlockedNodeIds;

        public SelectionOutcome(
                OutboundNode selectedNode,
                long mtprotoRttMs,
                boolean udpRelayOk,
                boolean switchedFromCurrent,
                List<String> newlyBlockedNodeIds
        ) {
            this.selectedNode = selectedNode;
            this.mtprotoRttMs = mtprotoRttMs;
            this.udpRelayOk = udpRelayOk;
            this.switchedFromCurrent = switchedFromCurrent;
            this.newlyBlockedNodeIds = newlyBlockedNodeIds == null
                    ? Collections.<String>emptyList()
                    : Collections.unmodifiableList(new ArrayList<>(newlyBlockedNodeIds));
        }
    }

    private static final class Phase1Candidate {
        final OutboundNode node;
        final long tcpRttMs;
        final int order;

        Phase1Candidate(OutboundNode node, long tcpRttMs, int order) {
            this.node = node;
            this.tcpRttMs = tcpRttMs;
            this.order = order;
        }
    }

    private static final class VerifiedCandidate {
        final OutboundNode node;
        final TunnelCheckResult result;

        VerifiedCandidate(OutboundNode node, TunnelCheckResult result) {
            this.node = node;
            this.result = result;
        }
    }

    private static final Comparator<Phase1Candidate> PHASE1_COMPARATOR = new Comparator<Phase1Candidate>() {
        @Override
        public int compare(Phase1Candidate a, Phase1Candidate b) {
            int cmp = Long.compare(a.tcpRttMs, b.tcpRttMs);
            return cmp != 0 ? cmp : Integer.compare(a.order, b.order);
        }
    };

    private final TcpRttProber tcpProber;
    private final MultiCandidateVerifier tunnelVerifier;
    private final int tcpTimeoutMs;
    private final int tunnelTimeoutMs;
    private final ConcurrentHashMap<String, ConcurrentHashMap<String, Long>> blockedForTgCache =
            new ConcurrentHashMap<>();

    public TwoStageNodeSelector(TcpRttProber tcpProber, MultiCandidateVerifier tunnelVerifier) {
        this(tcpProber, tunnelVerifier, DEFAULT_TCP_TIMEOUT_MS, DEFAULT_TUNNEL_TIMEOUT_MS);
    }

    public TwoStageNodeSelector(
            TcpRttProber tcpProber,
            MultiCandidateVerifier tunnelVerifier,
            int tcpTimeoutMs,
            int tunnelTimeoutMs
    ) {
        if (tcpProber == null) {
            throw new IllegalArgumentException("tcpProber must not be null");
        }
        if (tunnelVerifier == null) {
            throw new IllegalArgumentException("tunnelVerifier must not be null");
        }
        if (tcpTimeoutMs <= 0 || tunnelTimeoutMs <= 0) {
            throw new IllegalArgumentException("timeouts must be > 0");
        }
        this.tcpProber = tcpProber;
        this.tunnelVerifier = tunnelVerifier;
        this.tcpTimeoutMs = tcpTimeoutMs;
        this.tunnelTimeoutMs = tunnelTimeoutMs;
    }

    public SelectionOutcome selectBestNode(
            List<OutboundNode> allNodes,
            String networkKey,
            OutboundNode currentActiveNode,
            Long currentActiveRttMs,
            boolean isCallActive,
            long nowMs
    ) {
        boolean currentHealthy = currentActiveNode != null
                && currentActiveRttMs != null
                && currentActiveRttMs.longValue() > 0L;

        if (isCallActive && currentHealthy) {
            return new SelectionOutcome(
                    currentActiveNode,
                    currentActiveRttMs.longValue(),
                    currentActiveNode.isUdpCapable(),
                    false,
                    Collections.<String>emptyList()
            );
        }

        if (allNodes == null || allNodes.isEmpty()) {
            return emptyFailure(Collections.<String>emptyList());
        }

        boolean currentInAllNodes = containsNodeId(allNodes, currentActiveNode);
        String normalizedNetKey = normalizeNetworkKey(networkKey);
        List<OutboundNode> eligibleNodes = filterEligibleNodes(allNodes, normalizedNetKey, nowMs);
        if (eligibleNodes.isEmpty()) {
            return emptyFailure(Collections.<String>emptyList());
        }

        Set<String> phase1ReachableIds = new HashSet<>();
        List<OutboundNode> topCandidates = runPhase1Probe(eligibleNodes, phase1ReachableIds);
        if (topCandidates.isEmpty()) {
            return emptyFailure(Collections.<String>emptyList());
        }

        boolean currentReachedInPhase1 = currentHealthy
                && phase1ReachableIds.contains(currentActiveNode.getId());

        if (Thread.currentThread().isInterrupted()) {
            return emptyFailure(Collections.<String>emptyList());
        }

        Map<String, TunnelCheckResult> phase2Results = runPhase2Verify(topCandidates);
        List<String> newlyBlocked = new ArrayList<>();
        List<VerifiedCandidate> verified = new ArrayList<>();
        VerifiedCandidate currentVerified = null;
        boolean currentFailedInPhase2 = false;

        for (int i = 0; i < topCandidates.size(); i++) {
            OutboundNode candidate = topCandidates.get(i);
            TunnelCheckResult result = phase2Results != null ? phase2Results.get(candidate.getId()) : null;
            if (result == null || result.mtprotoRttMs <= 0L) {
                markNodeBlocked(normalizedNetKey, candidate.getId(), nowMs);
                newlyBlocked.add(candidate.getId());
                if (currentActiveNode != null && candidate.getId().equals(currentActiveNode.getId())) {
                    currentFailedInPhase2 = true;
                }
            } else {
                VerifiedCandidate vc = new VerifiedCandidate(candidate, result);
                verified.add(vc);
                if (currentActiveNode != null && candidate.getId().equals(currentActiveNode.getId())) {
                    currentVerified = vc;
                }
            }
        }

        boolean canRetainCurrent = currentHealthy
                && currentInAllNodes
                && !isNodeBlocked(normalizedNetKey, currentActiveNode.getId(), nowMs)
                && currentReachedInPhase1
                && !currentFailedInPhase2;

        if (verified.isEmpty()) {
            if (canRetainCurrent) {
                return keepCurrentOutcome(currentActiveNode, currentActiveRttMs.longValue(), null, newlyBlocked);
            }
            return emptyFailure(newlyBlocked);
        }

        VerifiedCandidate winner = pickBestVerified(verified, currentActiveNode);
        if (canRetainCurrent) {
            if (winner.node.getId().equals(currentActiveNode.getId())) {
                return new SelectionOutcome(
                        currentActiveNode,
                        winner.result.mtprotoRttMs,
                        winner.result.udpRelayOk,
                        false,
                        newlyBlocked
                );
            }
            long currentBaseline = currentActiveRttMs.longValue();
            if (!passesHysteresis(currentBaseline, winner.result.mtprotoRttMs)) {
                return keepCurrentOutcome(currentActiveNode, currentBaseline, currentVerified, newlyBlocked);
            }
        }

        boolean switched = currentActiveNode != null && !winner.node.getId().equals(currentActiveNode.getId());
        return new SelectionOutcome(
                winner.node,
                winner.result.mtprotoRttMs,
                winner.result.udpRelayOk,
                switched,
                newlyBlocked
        );
    }

    public void clearNegativeCache() {
        blockedForTgCache.clear();
    }

    public void clearNegativeCacheForNetwork(String networkKey) {
        blockedForTgCache.remove(normalizeNetworkKey(networkKey));
    }

    public boolean isBlockedForTelegram(String networkKey, String nodeId, long nowMs) {
        return nodeId != null && isNodeBlocked(normalizeNetworkKey(networkKey), nodeId, nowMs);
    }

    public void markNodeBlockedForTelegram(String networkKey, String nodeId, long nowMs) {
        if (nodeId != null && !nodeId.isEmpty()) {
            markNodeBlocked(normalizeNetworkKey(networkKey), nodeId, nowMs);
        }
    }

    public void unblockNodesAllNetworks(Collection<String> nodeIds) {
        if (nodeIds == null || nodeIds.isEmpty()) {
            return;
        }
        for (ConcurrentHashMap<String, Long> perNetwork : blockedForTgCache.values()) {
            for (String nodeId : nodeIds) {
                if (nodeId != null) {
                    perNetwork.remove(nodeId);
                }
            }
        }
    }

    private static boolean containsNodeId(List<OutboundNode> allNodes, OutboundNode target) {
        if (target == null || allNodes == null) {
            return false;
        }
        String targetId = target.getId();
        for (int i = 0; i < allNodes.size(); i++) {
            OutboundNode node = allNodes.get(i);
            if (node != null && targetId.equals(node.getId())) {
                return true;
            }
        }
        return false;
    }

    private List<OutboundNode> filterEligibleNodes(List<OutboundNode> allNodes, String networkKey, long nowMs) {
        List<OutboundNode> eligible = new ArrayList<>();
        Set<String> seenIds = new HashSet<>();
        for (int i = 0; i < allNodes.size(); i++) {
            OutboundNode node = allNodes.get(i);
            if (node == null || !seenIds.add(node.getId())) {
                continue;
            }
            if (!isNodeBlocked(networkKey, node.getId(), nowMs)) {
                eligible.add(node);
            }
        }
        return eligible;
    }

    private List<OutboundNode> runPhase1Probe(List<OutboundNode> eligibleNodes, Set<String> reachableIdsOut) {
        int poolSize = Math.min(MAX_PROBE_THREADS, eligibleNodes.size());
        final AtomicInteger threadIndex = new AtomicInteger(1);
        ExecutorService executor = Executors.newFixedThreadPool(poolSize, new ThreadFactory() {
            @Override
            public Thread newThread(Runnable r) {
                Thread t = new Thread(r, "vpnbypass-p1-probe-" + threadIndex.getAndIncrement());
                t.setDaemon(true);
                return t;
            }
        });

        try {
            List<Future<Phase1Candidate>> futures = new ArrayList<>(eligibleNodes.size());
            for (int i = 0; i < eligibleNodes.size(); i++) {
                final OutboundNode node = eligibleNodes.get(i);
                final int order = i;
                futures.add(executor.submit(new Callable<Phase1Candidate>() {
                    @Override
                    public Phase1Candidate call() {
                        try {
                            long rtt = tcpProber.measureRttMs(node, tcpTimeoutMs);
                            return rtt > 0L ? new Phase1Candidate(node, rtt, order) : null;
                        } catch (RuntimeException e) {
                            SafeLogger.warn(TAG, "Phase 1 probe failed for node " + node.getId() + ": " + e.getMessage());
                            return null;
                        }
                    }
                }));
            }

            List<Phase1Candidate> reachable = new ArrayList<>();
            long futureTimeoutMs = tcpTimeoutMs + 1000L;
            for (int i = 0; i < futures.size(); i++) {
                Future<Phase1Candidate> future = futures.get(i);
                try {
                    Phase1Candidate candidate = future.get(futureTimeoutMs, TimeUnit.MILLISECONDS);
                    if (candidate != null) {
                        reachable.add(candidate);
                        reachableIdsOut.add(candidate.node.getId());
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    SafeLogger.warn(TAG, "Phase 1 probe interrupted");
                    break;
                } catch (TimeoutException e) {
                    future.cancel(true);
                    SafeLogger.warn(TAG, "Phase 1 probe timed out after " + futureTimeoutMs + " ms");
                } catch (ExecutionException e) {
                    SafeLogger.warn(TAG, "Phase 1 probe execution error: " + e.getMessage());
                }
            }

            if (reachable.isEmpty()) {
                return Collections.emptyList();
            }

            Collections.sort(reachable, PHASE1_COMPARATOR);
            int limit = Math.min(PHASE1_TOP_N, reachable.size());
            List<OutboundNode> topCandidates = new ArrayList<>(limit);
            for (int i = 0; i < limit; i++) {
                topCandidates.add(reachable.get(i).node);
            }
            return topCandidates;
        } finally {
            shutdownExecutorCleanly(executor);
        }
    }

    private Map<String, TunnelCheckResult> runPhase2Verify(List<OutboundNode> topCandidates) {
        try {
            return tunnelVerifier.verifyCandidates(Collections.unmodifiableList(topCandidates), tunnelTimeoutMs);
        } catch (RuntimeException e) {
            SafeLogger.warn(TAG, "Phase 2 verification threw exception: " + e.getMessage());
            return Collections.emptyMap();
        }
    }

    private static VerifiedCandidate pickBestVerified(List<VerifiedCandidate> verified, OutboundNode currentActiveNode) {
        long minRtt = Long.MAX_VALUE;
        for (int i = 0; i < verified.size(); i++) {
            long rtt = verified.get(i).result.mtprotoRttMs;
            if (rtt < minRtt) {
                minRtt = rtt;
            }
        }

        VerifiedCandidate bestUdp = null;
        VerifiedCandidate bestOverall = null;
        for (int i = 0; i < verified.size(); i++) {
            VerifiedCandidate candidate = verified.get(i);
            if (isBetter(candidate, bestOverall, currentActiveNode)) {
                bestOverall = candidate;
            }
            if (candidate.result.udpRelayOk && candidate.result.mtprotoRttMs <= minRtt + UDP_PREFERENCE_DELTA_MS) {
                if (isBetter(candidate, bestUdp, currentActiveNode)) {
                    bestUdp = candidate;
                }
            }
        }

        return bestUdp != null ? bestUdp : bestOverall;
    }

    private static boolean isBetter(
            VerifiedCandidate candidate,
            VerifiedCandidate currentBest,
            OutboundNode currentActiveNode
    ) {
        if (currentBest == null) {
            return true;
        }
        long candRtt = candidate.result.mtprotoRttMs;
        long bestRtt = currentBest.result.mtprotoRttMs;
        if (candRtt != bestRtt) {
            return candRtt < bestRtt;
        }
        if (candidate.result.udpRelayOk != currentBest.result.udpRelayOk) {
            return candidate.result.udpRelayOk;
        }
        if (currentActiveNode != null) {
            boolean candIsCurrent = candidate.node.getId().equals(currentActiveNode.getId());
            boolean bestIsCurrent = currentBest.node.getId().equals(currentActiveNode.getId());
            if (candIsCurrent != bestIsCurrent) {
                return candIsCurrent;
            }
        }
        return false;
    }

    private static boolean passesHysteresis(long currentRttMs, long newRttMs) {
        return (currentRttMs - newRttMs) >= HYSTERESIS_MIN_IMPROVEMENT_MS
                && (4L * newRttMs) <= (3L * currentRttMs);
    }

    private static SelectionOutcome keepCurrentOutcome(
            OutboundNode currentActiveNode,
            long currentBaselineRttMs,
            VerifiedCandidate currentVerified,
            List<String> newlyBlocked
    ) {
        if (currentVerified != null) {
            return new SelectionOutcome(
                    currentActiveNode,
                    currentVerified.result.mtprotoRttMs,
                    currentVerified.result.udpRelayOk,
                    false,
                    newlyBlocked
            );
        }
        return new SelectionOutcome(
                currentActiveNode,
                currentBaselineRttMs,
                currentActiveNode.isUdpCapable(),
                false,
                newlyBlocked
        );
    }

    private static SelectionOutcome emptyFailure(List<String> newlyBlocked) {
        return new SelectionOutcome(null, -1L, false, false, newlyBlocked);
    }

    private boolean isNodeBlocked(String networkKey, String nodeId, long nowMs) {
        ConcurrentHashMap<String, Long> perNetwork = blockedForTgCache.get(networkKey);
        if (perNetwork == null) {
            return false;
        }
        Long blockedUntil = perNetwork.get(nodeId);
        if (blockedUntil == null) {
            return false;
        }
        if (nowMs < blockedUntil.longValue()) {
            return true;
        }
        perNetwork.remove(nodeId, blockedUntil);
        return false;
    }

    private void markNodeBlocked(String networkKey, String nodeId, long nowMs) {
        ConcurrentHashMap<String, Long> perNetwork = blockedForTgCache.get(networkKey);
        if (perNetwork == null) {
            ConcurrentHashMap<String, Long> created = new ConcurrentHashMap<>();
            ConcurrentHashMap<String, Long> existing = blockedForTgCache.putIfAbsent(networkKey, created);
            perNetwork = existing != null ? existing : created;
        }
        perNetwork.put(nodeId, Long.valueOf(nowMs + NEGATIVE_CACHE_TTL_MS));
    }

    private static String normalizeNetworkKey(String networkKey) {
        if (networkKey == null) {
            return DEFAULT_NETWORK_KEY;
        }
        String trimmed = networkKey.trim();
        return trimmed.isEmpty() ? DEFAULT_NETWORK_KEY : trimmed;
    }

    private static void shutdownExecutorCleanly(ExecutorService executor) {
        executor.shutdown();
        try {
            if (!executor.awaitTermination(1L, TimeUnit.SECONDS)) {
                executor.shutdownNow();
            }
        } catch (InterruptedException e) {
            executor.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }
}
