package org.telegram.vpnbypass.core.xray;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.Test;
import org.telegram.vpnbypass.core.model.OutboundNode;
import org.telegram.vpnbypass.core.parser.SubscriptionParser;
import org.telegram.vpnbypass.core.security.SessionCredentials;
import org.telegram.vpnbypass.core.util.Base64Compat;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

public class XrayConfigSynthesizerTest {

    private static final String VALID_32B_PBK = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY";

    @Test
    public void synthesizeOperationalConfig_vlessRealityAndHttpToggleAndBlockPrivateRule() {
        String uri = "vless://550e8400-e29b-41d4-a716-446655440000@[2001:db8::10]:443"
                + "?type=xhttp&security=reality&sni=cdn.example.com&fp=chrome&pbk=" + VALID_32B_PBK + "&sid=a1b2&spx=%2F&path=%2Fapi&mode=packet-up"
                + "&extra=%7B%22xPaddingBytes%22%3A%22100-500%22%2C%22downloadSettings%22%3A%7B%22address%22%3A%22127.0.0.1%22%7D%7D#Node1";
        OutboundNode node = SubscriptionParser.parse(uri.getBytes(StandardCharsets.UTF_8)).get(0);
        SessionCredentials creds = SessionCredentials.of(10808, 10809, "user123", "pass456");

        String jsonWithHttp = XrayConfigSynthesizer.synthesizeOperationalConfig(node, creds, true);
        JsonObject root = JsonParser.parseString(jsonWithHttp).getAsJsonObject();

        JsonObject log = root.getAsJsonObject("log");
        assertEquals("none", log.get("loglevel").getAsString());
        assertEquals("none", log.get("access").getAsString());
        assertEquals("", log.get("error").getAsString());

        JsonArray inbounds = root.getAsJsonArray("inbounds");
        assertEquals(2, inbounds.size());
        JsonObject socksIn = inbounds.get(0).getAsJsonObject();
        assertEquals("socks-in", socksIn.get("tag").getAsString());
        assertEquals("127.0.0.1", socksIn.get("listen").getAsString());
        assertEquals(10808, socksIn.get("port").getAsInt());
        assertEquals("socks", socksIn.get("protocol").getAsString());
        assertEquals("password", socksIn.getAsJsonObject("settings").get("auth").getAsString());
        assertEquals("user123", socksIn.getAsJsonObject("settings").getAsJsonArray("accounts").get(0).getAsJsonObject().get("user").getAsString());

        JsonObject httpIn = inbounds.get(1).getAsJsonObject();
        assertEquals("http-in", httpIn.get("tag").getAsString());
        assertEquals(10809, httpIn.get("port").getAsInt());
        assertEquals("http", httpIn.get("protocol").getAsString());
        assertFalse(httpIn.getAsJsonObject("settings").get("allowTransparent").getAsBoolean());

        JsonArray outbounds = root.getAsJsonArray("outbounds");
        assertEquals(2, outbounds.size());
        JsonObject proxyOut = outbounds.get(0).getAsJsonObject();
        assertEquals("proxy-out", proxyOut.get("tag").getAsString());
        assertEquals("vless", proxyOut.get("protocol").getAsString());
        JsonObject vnext = proxyOut.getAsJsonObject("settings").getAsJsonArray("vnext").get(0).getAsJsonObject();
        assertEquals("2001:db8::10", vnext.get("address").getAsString());
        assertEquals(443, vnext.get("port").getAsInt());

        JsonObject stream = proxyOut.getAsJsonObject("streamSettings");
        assertEquals("xhttp", stream.get("network").getAsString());
        assertEquals("reality", stream.get("security").getAsString());
        assertEquals(VALID_32B_PBK, stream.getAsJsonObject("realitySettings").get("publicKey").getAsString());
        JsonObject xhttp = stream.getAsJsonObject("xhttpSettings");
        assertEquals("/api", xhttp.get("path").getAsString());
        assertEquals("packet-up", xhttp.get("mode").getAsString());
        assertTrue(xhttp.getAsJsonObject("extra").has("xPaddingBytes"));
        assertFalse(xhttp.getAsJsonObject("extra").has("downloadSettings"));

        JsonObject blackhole = outbounds.get(1).getAsJsonObject();
        assertEquals("block-private", blackhole.get("tag").getAsString());
        assertEquals("blackhole", blackhole.get("protocol").getAsString());

        JsonObject routing = root.getAsJsonObject("routing");
        assertEquals("IPIfNonMatch", routing.get("domainStrategy").getAsString());
        JsonArray rules = routing.getAsJsonArray("rules");
        assertEquals(2, rules.size());
        JsonObject ipRule = rules.get(0).getAsJsonObject();
        assertEquals("block-private", ipRule.get("outboundTag").getAsString());
        String ipArrStr = ipRule.getAsJsonArray("ip").toString();
        assertTrue(ipArrStr.contains("127.0.0.0/8"));
        assertTrue(ipArrStr.contains("fc00::/7"));
        assertTrue(ipArrStr.contains("224.0.0.0/4"));
        assertTrue(ipArrStr.contains("240.0.0.0/4"));
        assertTrue(ipArrStr.contains("ff00::/8"));
        assertTrue(ipArrStr.contains("64:ff9b::/96"));
        assertFalse(ipArrStr.contains("::ffff:0:0/96"));
        assertFalse(ipRule.has("domain"));
        JsonObject domRule = rules.get(1).getAsJsonObject();
        assertEquals("block-private", domRule.get("outboundTag").getAsString());
        String domArrStr = domRule.getAsJsonArray("domain").toString();
        assertTrue(domArrStr.contains("localhost"));
        assertTrue(domArrStr.contains("domain:local"));
        assertTrue(domArrStr.contains("home.arpa"));
        assertTrue(domArrStr.contains("domain:home.arpa"));
        assertTrue(domArrStr.contains("domain:lan"));
        assertTrue(domArrStr.contains("domain:internal"));
        assertTrue(domArrStr.contains("domain:localdomain"));
        assertFalse(domRule.has("ip"));

        String jsonNoHttp = XrayConfigSynthesizer.synthesizeOperationalConfig(node, creds, false);
        JsonObject rootNoHttp = JsonParser.parseString(jsonNoHttp).getAsJsonObject();
        assertEquals(1, rootNoHttp.getAsJsonArray("inbounds").size());
    }

    @Test
    public void synthesizeOperationalConfig_hysteria2FinalmaskWireguardVmessNoAlterIdAndSs2022() {
        String vmessB64 = Base64Compat.encode(
                ("{\"v\":\"2\",\"ps\":\"VMess\",\"add\":\"203.0.113.50\",\"port\":443,"
                        + "\"id\":\"550e8400-e29b-41d4-a716-446655440099\",\"aid\":0,\"scy\":\"auto\",\"net\":\"tcp\",\"tls\":\"tls\",\"sni\":\"vm.example.com\"}")
                        .getBytes(StandardCharsets.UTF_8));
        String sub = ""
                + "hy2://authPw@198.51.100.20:8443?sni=hy.example.com&obfs=salamander&obfs-password=salPw&mport=20000-25000&up=50&down=100#HY2\n"
                + "wireguard://wgPrivKey@[2001:db8::5]:51820?publickey=wgPubKey&presharedkey=wgPsk&address=10.8.0.2/32&mtu=1380&reserved=7,8,9#WG\n"
                + "ss://2022-blake3-aes-128-gcm:c2VydmVyS2V5MTIzNDU2Nw%3D%3D@198.51.100.31:8389#SS2022\n"
                + "vmess://" + vmessB64 + "\n";
        List<OutboundNode> nodes = SubscriptionParser.parse(sub.getBytes(StandardCharsets.UTF_8));
        assertEquals(4, nodes.size());
        SessionCredentials creds = SessionCredentials.generate(10808, 0);

        // Hysteria2 finalmask schema check
        JsonObject hyRoot = JsonParser.parseString(
                XrayConfigSynthesizer.synthesizeOperationalConfig(nodes.get(0), creds, false)).getAsJsonObject();
        JsonObject hyOut = hyRoot.getAsJsonArray("outbounds").get(0).getAsJsonObject();
        assertEquals("hysteria", hyOut.get("protocol").getAsString());
        assertEquals(2, hyOut.getAsJsonObject("settings").get("version").getAsInt());
        JsonObject hyStream = hyOut.getAsJsonObject("streamSettings");
        assertEquals("hysteria", hyStream.get("network").getAsString());
        assertEquals("tls", hyStream.get("security").getAsString());
        assertFalse(hyStream.getAsJsonObject("tlsSettings").get("allowInsecure").getAsBoolean());

        JsonObject hySettings = hyStream.getAsJsonObject("hysteriaSettings");
        assertEquals(2, hySettings.get("version").getAsInt());
        assertEquals("authPw", hySettings.get("auth").getAsString());
        assertFalse(hySettings.has("obfs"));
        assertFalse(hySettings.has("up"));
        assertFalse(hySettings.has("down"));
        assertFalse(hySettings.has("udphop"));

        JsonObject finalmask = hyStream.getAsJsonObject("finalmask");
        JsonArray udpMasks = finalmask.getAsJsonArray("udp");
        assertEquals(1, udpMasks.size());
        assertEquals("salamander", udpMasks.get(0).getAsJsonObject().get("type").getAsString());
        assertEquals("salPw", udpMasks.get(0).getAsJsonObject().getAsJsonObject("settings").get("password").getAsString());

        JsonObject quicParams = finalmask.getAsJsonObject("quicParams");
        assertEquals("brutal", quicParams.get("congestion").getAsString());
        assertEquals("50 mbps", quicParams.get("brutalUp").getAsString());
        assertEquals("100 mbps", quicParams.get("brutalDown").getAsString());
        JsonObject udpHop = quicParams.getAsJsonObject("udpHop");
        assertEquals("20000-25000", udpHop.get("ports").getAsString());
        assertEquals(30, udpHop.get("interval").getAsInt());

        // Hysteria2 with udpHop only (no brutal) & allowInsecure=true
        String hyHopOnlyUri = "hy2://authPw@198.51.100.21:8443?sni=hy2.example.com&mport=30000-31000&insecure=1#HY2-Hop";
        OutboundNode hyHopOnly = SubscriptionParser.parse(hyHopOnlyUri.getBytes(StandardCharsets.UTF_8)).get(0);
        JsonObject hyHopRoot = JsonParser.parseString(
                XrayConfigSynthesizer.synthesizeOperationalConfig(hyHopOnly, creds, false)).getAsJsonObject();
        JsonObject hyHopStream = hyHopRoot.getAsJsonArray("outbounds").get(0).getAsJsonObject().getAsJsonObject("streamSettings");
        assertTrue(hyHopStream.getAsJsonObject("tlsSettings").get("allowInsecure").getAsBoolean());
        JsonObject hyHopFinalmask = hyHopStream.getAsJsonObject("finalmask");
        assertFalse(hyHopFinalmask.has("udp"));
        JsonObject hyHopQuic = hyHopFinalmask.getAsJsonObject("quicParams");
        assertFalse(hyHopQuic.has("congestion"));
        assertEquals("30000-31000", hyHopQuic.getAsJsonObject("udpHop").get("ports").getAsString());
        assertEquals(30, hyHopQuic.getAsJsonObject("udpHop").get("interval").getAsInt());

        // WireGuard
        JsonObject wgRoot = JsonParser.parseString(
                XrayConfigSynthesizer.synthesizeOperationalConfig(nodes.get(1), creds, false)).getAsJsonObject();
        JsonObject wgOut = wgRoot.getAsJsonArray("outbounds").get(0).getAsJsonObject();
        assertEquals("wireguard", wgOut.get("protocol").getAsString());
        JsonObject wgSet = wgOut.getAsJsonObject("settings");
        assertEquals("wgPrivKey", wgSet.get("secretKey").getAsString());
        assertEquals(1380, wgSet.get("mtu").getAsInt());
        assertEquals("[2001:db8::5]:51820", wgSet.getAsJsonArray("peers").get(0).getAsJsonObject().get("endpoint").getAsString());

        // SS-2022
        JsonObject ssRoot = JsonParser.parseString(
                XrayConfigSynthesizer.synthesizeOperationalConfig(nodes.get(2), creds, false)).getAsJsonObject();
        JsonObject ssOut = ssRoot.getAsJsonArray("outbounds").get(0).getAsJsonObject();
        assertEquals("shadowsocks", ssOut.get("protocol").getAsString());
        assertEquals("2022-blake3-aes-128-gcm",
                ssOut.getAsJsonObject("settings").getAsJsonArray("servers").get(0).getAsJsonObject().get("method").getAsString());

        // VMess omits deprecated alterId
        JsonObject vmessRoot = JsonParser.parseString(
                XrayConfigSynthesizer.synthesizeOperationalConfig(nodes.get(3), creds, false)).getAsJsonObject();
        JsonObject vmessUser = vmessRoot.getAsJsonArray("outbounds").get(0).getAsJsonObject()
                .getAsJsonObject("settings").getAsJsonArray("vnext").get(0).getAsJsonObject()
                .getAsJsonArray("users").get(0).getAsJsonObject();
        assertFalse(vmessUser.has("alterId"));
        assertEquals("auto", vmessUser.get("security").getAsString());
    }

    @Test
    public void synthesizeMultiProbeConfig_mapsInboundsOneToOneWithBlockPrivateRuleFirst() {
        String sub = ""
                + "vless://550e8400-e29b-41d4-a716-446655440000@198.51.100.10:443?type=tcp&security=tls&sni=a.example.com#N1\n"
                + "trojan://pass123@198.51.100.11:443?sni=b.example.com#N2\n";
        List<OutboundNode> candidates = SubscriptionParser.parse(sub.getBytes(StandardCharsets.UTF_8));
        SessionCredentials creds = SessionCredentials.of(10808, 0, "probeU", "probeP");

        String json = XrayConfigSynthesizer.synthesizeMultiProbeConfig(candidates, Arrays.asList(19001, 19002), creds);
        JsonObject root = JsonParser.parseString(json).getAsJsonObject();

        JsonArray inbounds = root.getAsJsonArray("inbounds");
        assertEquals(2, inbounds.size());
        assertEquals(19001, inbounds.get(0).getAsJsonObject().get("port").getAsInt());
        assertEquals(19002, inbounds.get(1).getAsJsonObject().get("port").getAsInt());
        String inTag0 = inbounds.get(0).getAsJsonObject().get("tag").getAsString();
        String inTag1 = inbounds.get(1).getAsJsonObject().get("tag").getAsString();

        JsonArray outbounds = root.getAsJsonArray("outbounds");
        assertEquals(3, outbounds.size());
        assertEquals("candidate-out-0", outbounds.get(0).getAsJsonObject().get("tag").getAsString());
        assertEquals("candidate-out-1", outbounds.get(1).getAsJsonObject().get("tag").getAsString());
        assertEquals("block-private", outbounds.get(2).getAsJsonObject().get("tag").getAsString());

        JsonArray rules = root.getAsJsonObject("routing").getAsJsonArray("rules");
        assertEquals(4, rules.size());
        assertEquals("block-private", rules.get(0).getAsJsonObject().get("outboundTag").getAsString());
        assertTrue(rules.get(0).getAsJsonObject().has("ip"));
        assertEquals("block-private", rules.get(1).getAsJsonObject().get("outboundTag").getAsString());
        assertTrue(rules.get(1).getAsJsonObject().has("domain"));
        assertEquals(inTag0, rules.get(2).getAsJsonObject().getAsJsonArray("inboundTag").get(0).getAsString());
        assertEquals("candidate-out-0", rules.get(2).getAsJsonObject().get("outboundTag").getAsString());
        assertEquals(inTag1, rules.get(3).getAsJsonObject().getAsJsonArray("inboundTag").get(0).getAsString());
        assertEquals("candidate-out-1", rules.get(3).getAsJsonObject().get("outboundTag").getAsString());
    }

    @Test
    public void synthesize_normalizesOddShortIdAndStandardBase64RealityPublicKey() {
        String stdPbk = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYitkZWY=";
        String uri = "vless://550e8400-e29b-41d4-a716-446655440000@198.51.100.10:443"
                + "?type=tcp&security=reality&sni=cdn.example.com&fp=chrome&pbk=" + stdPbk
                + "&sid=abc&allowInsecure=1#OddSid";
        OutboundNode node = SubscriptionParser.parse(uri.getBytes(StandardCharsets.UTF_8)).get(0);
        SessionCredentials creds = SessionCredentials.generate(10808, 0);

        JsonObject root = JsonParser.parseString(
                XrayConfigSynthesizer.synthesizeOperationalConfig(node, creds, false)).getAsJsonObject();
        JsonObject stream = root.getAsJsonArray("outbounds").get(0).getAsJsonObject().getAsJsonObject("streamSettings");
        assertEquals("reality", stream.get("security").getAsString());
        assertFalse(stream.has("tlsSettings"));
        JsonObject reality = stream.getAsJsonObject("realitySettings");
        assertEquals("0abc", reality.get("shortId").getAsString());
        assertEquals("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYitkZWY", reality.get("publicKey").getAsString());
    }

    @Test
    public void synthesize_rejectsUnsafeNodeOrMismatchedPorts() {
        OutboundNode unsafe = OutboundNode.builder()
                .protocol(OutboundNode.Protocol.VLESS)
                .transport(OutboundNode.Transport.TCP)
                .security(OutboundNode.Security.TLS)
                .host("127.0.0.1")
                .port(443)
                .credential("550e8400-e29b-41d4-a716-446655440000")
                .build();
        SessionCredentials creds = SessionCredentials.generate(10808, 0);
        assertThrows(IllegalArgumentException.class,
                () -> XrayConfigSynthesizer.synthesizeOperationalConfig(unsafe, creds, false));

        String validSub = "trojan://pass@198.51.100.11:443?sni=b.example.com#N1\n";
        List<OutboundNode> validList = SubscriptionParser.parse(validSub.getBytes(StandardCharsets.UTF_8));
        assertThrows(IllegalArgumentException.class,
                () -> XrayConfigSynthesizer.synthesizeMultiProbeConfig(validList, Arrays.asList(19001, 19002), creds));
    }
}
