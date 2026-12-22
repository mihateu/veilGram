package org.telegram.vpnbypass.core.parser;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.Test;
import org.telegram.vpnbypass.core.model.OutboundNode;
import org.telegram.vpnbypass.core.util.Base64Compat;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

public class SubscriptionParserTest {

    // 32 zero-padded bytes encoded as Base64URL and standard Base64 (with '+')
    private static final String VALID_32B_PBK_URL = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY";
    private static final String VALID_32B_PBK_PLUS = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYitkZWY=";

    @Test
    public void parse_vlessAllTransportsAndRealityVision() {
        String payload = ""
                + "vless://550e8400-e29b-41d4-a716-446655440000@198.51.100.10:443"
                + "?type=tcp&security=reality&sni=www.example.com&fp=chrome&pbk=" + VALID_32B_PBK_URL + "&sid=ab12&spx=%2F&flow=xtls-rprx-vision#DE%20Vision\n"
                + "vless://550e8400-e29b-41d4-a716-446655440001@cdn.example.com:443"
                + "?type=grpc&security=tls&sni=cdn.example.com&serviceName=tunSvc&mode=multi&alpn=h2#GRPC%20Node\n"
                + "vless://550e8400-e29b-41d4-a716-446655440002@ws.example.com:443"
                + "?type=ws&security=tls&host=ws.example.com&path=%2Fws%2Fv1#WS%20Node\n"
                + "vless://550e8400-e29b-41d4-a716-446655440003@xhttp.example.com:443"
                + "?type=xhttp&security=tls&host=xhttp.example.com&path=%2Fapi%2Fv1&mode=packet-up#XHTTP%20Node\n"
                + "vless://550e8400-e29b-41d4-a716-446655440004@hu.example.com:443"
                + "?type=httpupgrade&security=tls&host=hu.example.com&path=%2Fhu#HU%20Node\n";

        List<OutboundNode> nodes = SubscriptionParser.parse(payload.getBytes(StandardCharsets.UTF_8));
        assertEquals(5, nodes.size());

        OutboundNode vision = nodes.get(0);
        assertEquals(OutboundNode.Protocol.VLESS, vision.getProtocol());
        assertEquals(OutboundNode.Transport.TCP, vision.getTransport());
        assertEquals(OutboundNode.Security.REALITY, vision.getSecurity());
        assertEquals("198.51.100.10", vision.getHost());
        assertEquals(443, vision.getPort());
        assertEquals("DE Vision", vision.getDisplayName());
        assertEquals(16, vision.getId().length());
        assertTrue(vision.getId().matches("^[0-9a-f]{16}$"));
        assertEquals("xtls-rprx-vision", vision.getFlow());
        assertEquals(VALID_32B_PBK_URL, vision.getRealityPublicKey());
        assertEquals("ab12", vision.getRealityShortId());

        assertEquals(OutboundNode.Transport.GRPC, nodes.get(1).getTransport());
        assertTrue(nodes.get(1).isGrpcMultiMode());
        assertEquals("tunSvc", nodes.get(1).getServiceName());

        assertEquals(OutboundNode.Transport.WS, nodes.get(2).getTransport());
        assertEquals("/ws/v1", nodes.get(2).getPath());

        assertEquals(OutboundNode.Transport.XHTTP, nodes.get(3).getTransport());
        assertEquals("/api/v1", nodes.get(3).getPath());
        assertEquals("packet-up", nodes.get(3).getXhttpMode());

        assertEquals(OutboundNode.Transport.HTTPUPGRADE, nodes.get(4).getTransport());
        assertEquals("/hu", nodes.get(4).getPath());
    }

    @Test
    public void parse_hysteria2TrojanShadowsocksClassicAnd2022VmessWireguard() {
        String vmessJson = "{\"v\":\"2\",\"ps\":\"VMess-AEAD\",\"add\":\"203.0.113.50\",\"port\":\"443\","
                + "\"id\":\"550e8400-e29b-41d4-a716-446655440099\",\"aid\":\"0\",\"scy\":\"auto\","
                + "\"net\":\"ws\",\"type\":\"none\",\"host\":\"vm.example.com\",\"path\":\"/vm\",\"tls\":\"tls\",\"sni\":\"vm.example.com\"}";
        String vmessB64 = Base64Compat.encode(vmessJson.getBytes(StandardCharsets.UTF_8));
        String ssClassicCred = Base64Compat.encodeUrlNoPad("aes-256-gcm:classicPass".getBytes(StandardCharsets.UTF_8));

        String payload = ""
                + "hy2://hy2Secret@198.51.100.20:8443?sni=hy.example.com&obfs=salamander&obfs-password=salPass&mport=20000-30000&up=100&down=200#HY2\n"
                + "trojan://trojanPass@trojan.example.com:443?sni=trojan.example.com&type=tcp#Trojan\n"
                + "ss://" + ssClassicCred + "@198.51.100.30:8388#SS-Classic\n"
                + "ss://YWVzLTI1Ni1nY206cGFzcw%3D%3D@198.51.100.32:8388#SS-PercentEncoded\n"
                + "ss://YWVzLTI1Ni1nY206cGFzcw%3D%3D@198.51.100.33:8388?plugin=obfs-local%3Bobfs%3Dhttp#SS-PluginSkipped\n"
                + "ss://2022-blake3-aes-128-gcm:c2VydmVyS2V5MTIzNDU2Nw%3D%3D@198.51.100.31:8389#SS-2022\n"
                + "vmess://" + vmessB64 + "\n"
                + "wireguard://privKeyBase64@198.51.100.40:51820?publickey=peerPub+Key=&presharedkey=pskVal&address=10.7.0.2/32,fd00::2/128&mtu=1280&reserved=1,2,3#WG\n";

        List<OutboundNode> nodes = SubscriptionParser.parse(payload.getBytes(StandardCharsets.UTF_8));
        assertEquals(7, nodes.size());

        OutboundNode hy2 = nodes.get(0);
        assertEquals(OutboundNode.Protocol.HYSTERIA2, hy2.getProtocol());
        assertEquals(OutboundNode.Transport.QUIC_HYSTERIA2, hy2.getTransport());
        assertEquals(OutboundNode.Security.TLS, hy2.getSecurity());
        assertEquals("salamander", hy2.getObfsType());
        assertEquals("20000-30000", hy2.getHopPorts());
        assertTrue(hy2.isUdpCapable());

        assertEquals(OutboundNode.Protocol.TROJAN, nodes.get(1).getProtocol());

        OutboundNode ssClassic = nodes.get(2);
        assertEquals(OutboundNode.Protocol.SHADOWSOCKS, ssClassic.getProtocol());
        assertEquals("aes-256-gcm", ssClassic.getCipher());

        OutboundNode ssPercent = nodes.get(3);
        assertEquals("aes-256-gcm", ssPercent.getCipher());
        assertEquals("pass", ssPercent.getCredential());
        assertEquals("SS-PercentEncoded", ssPercent.getDisplayName());

        OutboundNode ss2022 = nodes.get(4);
        assertEquals("2022-blake3-aes-128-gcm", ss2022.getCipher());
        assertEquals("c2VydmVyS2V5MTIzNDU2Nw==", ss2022.getCredential());

        OutboundNode vmess = nodes.get(5);
        assertEquals(OutboundNode.Protocol.VMESS, vmess.getProtocol());
        assertEquals(OutboundNode.Transport.WS, vmess.getTransport());
        assertEquals(OutboundNode.Security.TLS, vmess.getSecurity());

        OutboundNode wg = nodes.get(6);
        assertEquals(OutboundNode.Protocol.WIREGUARD, wg.getProtocol());
        assertEquals("peerPub+Key=", wg.getPeerPublicKey());
        assertEquals(1280, wg.getMtu());
        assertEquals(Arrays.asList(1, 2, 3), wg.getReserved());
    }

    @Test
    public void parse_preservesPlusInRealityPbkAndToleratesRawPercentInFragment() {
        String uri = "vless://550e8400-e29b-41d4-a716-446655440000@198.51.100.10:443"
                + "?type=tcp&security=reality&sni=cdn.example.com&fp=chrome&pbk=" + VALID_32B_PBK_PLUS
                + "&sid=a1b2&spx=%2F#DE - 42% Load\n";

        List<OutboundNode> nodes = SubscriptionParser.parse(uri.getBytes(StandardCharsets.UTF_8));
        assertEquals(1, nodes.size());
        assertEquals(VALID_32B_PBK_PLUS, nodes.get(0).getRealityPublicKey());
        assertEquals("DE - 42% Load", nodes.get(0).getDisplayName());
    }

    @Test
    public void parse_dirtyBase64_handlesBomCrlfUrlSafeNoPaddingAndSkipsUnsupported() {
        String inner = ""
                + "vless://550e8400-e29b-41d4-a716-446655440000@198.51.100.10:443?type=tcp&security=tls&sni=a.example.com#Valid1\r\n"
                + "tuic://uuid:pass@198.51.100.11:443?alpn=h3#UnsupportedTuic\r\n"
                + "vless://broken-missing-port\r\n"
                + "hy2://secret@198.51.100.12:8443?sni=b.example.com#Valid2\r\n";

        String b64UrlNoPad = Base64Compat.encodeUrlNoPad(inner.getBytes(StandardCharsets.UTF_8));
        String dirty = "\uFEFF" + b64UrlNoPad.substring(0, 20) + "\r\n  " + b64UrlNoPad.substring(20) + " \r\n";

        List<OutboundNode> nodes = SubscriptionParser.parse(dirty.getBytes(StandardCharsets.UTF_8));
        assertEquals(2, nodes.size());
        assertEquals("Valid1", nodes.get(0).getDisplayName());
        assertEquals("Valid2", nodes.get(1).getDisplayName());
    }

    @Test
    public void parse_ipv6AndUrlEncodedXhttpExtraSanitization() {
        String encodedExtra = "%7B%22xmux%22%3A%7B%22maxConcurrency%22%3A16%7D%2C%22headers%22%3A%7B%22X-Custom%22%3A%221%22%7D%2C%22scMaxEachPostBytes%22%3A1000000%2C%22scMinPostsIntervalMs%22%3A30%2C%22noGRPCHeaders%22%3Atrue%2C%22xPaddingBytes%22%3A%22100-1000%22%2C%22downloadSettings%22%3A%7B%22address%22%3A%22127.0.0.1%22%2C%22port%22%3A8080%7D%2C%22evilUnknown%22%3A%7B%22cmd%22%3A%22rm%20-rf%22%7D%7D";

        String uri = "vless://550e8400-e29b-41d4-a716-446655440000@[2001:db8::1]:443"
                + "?type=splithttp&security=reality&sni=cdn.example.com&fp=chrome&pbk=" + VALID_32B_PBK_URL + "&sid=12&spx=%2F"
                + "&path=%2Fapi%2Fv1&mode=stream-up&extra=" + encodedExtra
                + "#Node%202001:db8::1%20550e8400-e29b-41d4-a716-446655440000";

        List<OutboundNode> nodes = SubscriptionParser.parse(uri.getBytes(StandardCharsets.UTF_8));
        assertEquals(1, nodes.size());

        OutboundNode node = nodes.get(0);
        assertEquals("2001:db8::1", node.getHost());
        assertEquals(OutboundNode.Transport.XHTTP, node.getTransport());
        assertEquals("/api/v1", node.getPath());
        assertEquals("stream-up", node.getXhttpMode());

        assertFalse(node.getDisplayName().contains("2001:db8::1"));
        assertFalse(node.getDisplayName().contains("550e8400-e29b-41d4-a716-446655440000"));

        String str = node.toString();
        assertFalse(str.contains("550e8400-e29b-41d4-a716-446655440000"));
        assertFalse(str.contains(VALID_32B_PBK_URL));

        assertNotNull(node.getXhttpExtraJson());
        JsonObject extraObj = JsonParser.parseString(node.getXhttpExtraJson()).getAsJsonObject();
        assertTrue(extraObj.has("xmux"));
        assertTrue(extraObj.has("headers"));
        assertTrue(extraObj.has("scMaxEachPostBytes"));
        assertTrue(extraObj.has("scMinPostsIntervalMs"));
        assertTrue(extraObj.has("noGRPCHeaders"));
        assertTrue(extraObj.has("xPaddingBytes"));
        assertFalse(extraObj.has("downloadSettings"));
        assertFalse(extraObj.has("evilUnknown"));
    }

    @Test
    public void parse_xrayJsonObjectArrayAndBase64Wrapped() {
        String configObjJson = "{"
                + "\"remarks\":\"JSON-HY2\","
                + "\"outbounds\":["
                + "  {\"tag\":\"direct\",\"protocol\":\"freedom\"},"
                + "  {\"tag\":\"block\",\"protocol\":\"blackhole\"},"
                + "  {\"tag\":\"insecure-tls\",\"protocol\":\"trojan\",\"settings\":{\"servers\":[{\"address\":\"198.51.100.1\",\"port\":443,\"password\":\"pw\"}]},\"streamSettings\":{\"network\":\"tcp\",\"security\":\"tls\",\"tlsSettings\":{\"allowInsecure\":true}}},"
                + "  {\"tag\":\"proxy\",\"protocol\":\"hysteria\",\"settings\":{\"version\":2,\"address\":\"198.51.100.70\",\"port\":8443},"
                + "   \"streamSettings\":{\"network\":\"hysteria\",\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"hy.example.com\",\"alpn\":[\"h3\"],\"allowInsecure\":false},"
                + "   \"hysteriaSettings\":{\"version\":2,\"auth\":\"hyPass\"},"
                + "   \"finalmask\":{\"udp\":[{\"type\":\"salamander\",\"settings\":{\"password\":\"salPw\"}}],\"quicParams\":{\"congestion\":\"brutal\",\"brutalUp\":\"80 mbps\",\"brutalDown\":\"150 mbps\",\"udpHop\":{\"ports\":\"30000-31000\",\"interval\":20}}}}}"
                + "]"
                + "}";

        List<OutboundNode> objNodes = SubscriptionParser.parse(configObjJson.getBytes(StandardCharsets.UTF_8));
        assertEquals(2, objNodes.size());
        assertTrue(objNodes.get(0).isAllowInsecure());
        OutboundNode hy2 = objNodes.get(1);
        assertEquals("JSON-HY2", hy2.getDisplayName());
        assertEquals(OutboundNode.Protocol.HYSTERIA2, hy2.getProtocol());
        assertEquals("salamander", hy2.getObfsType());
        assertEquals("salPw", hy2.getObfsPassword());
        assertEquals("30000-31000", hy2.getHopPorts());
        assertEquals(20, hy2.getHopInterval());
        assertEquals(80, hy2.getUpMbps());
        assertEquals(150, hy2.getDownMbps());

        String jsonArray = "["
                + configObjJson + ","
                + "{\"tag\":\"Raw-VLESS\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"198.51.100.71\",\"port\":443,\"users\":[{\"id\":\"550e8400-e29b-41d4-a716-446655440000\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"xhttp\",\"security\":\"reality\",\"realitySettings\":{\"serverName\":\"www.example.com\",\"fingerprint\":\"chrome\",\"publicKey\":\"" + VALID_32B_PBK_URL + "\",\"shortId\":\"abcd\"},\"xhttpSettings\":{\"path\":\"/xh\",\"mode\":\"packet-up\",\"extra\":{\"xPaddingBytes\":\"100-200\",\"downloadSettings\":{\"address\":\"127.0.0.1\"}}}}}"
                + "]";
        List<OutboundNode> arrayNodes = SubscriptionParser.parse(jsonArray.getBytes(StandardCharsets.UTF_8));
        assertEquals(3, arrayNodes.size());
        assertEquals("Raw-VLESS", arrayNodes.get(2).getDisplayName());
        assertEquals(OutboundNode.Transport.XHTTP, arrayNodes.get(2).getTransport());
        assertFalse(arrayNodes.get(2).getXhttpExtraJson().contains("downloadSettings"));

        String b64Json = Base64Compat.encode(jsonArray.getBytes(StandardCharsets.UTF_8));
        List<OutboundNode> b64Nodes = SubscriptionParser.parse(b64Json.getBytes(StandardCharsets.UTF_8));
        assertEquals(3, b64Nodes.size());
    }

    @Test
    public void parse_clashYamlCompletenessAndRejectsAliasBomb() {
        String yaml = ""
                + "proxies:\n"
                + "  - name: Clash-VLESS\n"
                + "    type: vless\n"
                + "    server: 198.51.100.55\n"
                + "    port: 443\n"
                + "    uuid: 550e8400-e29b-41d4-a716-446655440000\n"
                + "    tls: true\n"
                + "    network: ws\n"
                + "    servername: clash.example.com\n"
                + "    ws-opts:\n"
                + "      path: /hu\n"
                + "      v2ray-http-upgrade: true\n"
                + "      headers:\n"
                + "        Host: clash.example.com\n"
                + "  - name: Clash-XHTTP\n"
                + "    type: vless\n"
                + "    server: 198.51.100.58\n"
                + "    port: 443\n"
                + "    uuid: 550e8400-e29b-41d4-a716-446655440009\n"
                + "    tls: true\n"
                + "    network: xhttp\n"
                + "    servername: xh.example.com\n"
                + "    xhttp-opts:\n"
                + "      path: /api\n"
                + "      mode: stream-one\n"
                + "      extra:\n"
                + "        xPaddingBytes: 100-300\n"
                + "        downloadSettings:\n"
                + "          address: 127.0.0.1\n"
                + "  - name: Clash-Insecure\n"
                + "    type: trojan\n"
                + "    server: 198.51.100.56\n"
                + "    port: 443\n"
                + "    password: secret\n"
                + "    skip-cert-verify: true\n"
                + "  - name: Clash-HY2\n"
                + "    type: hysteria2\n"
                + "    server: 198.51.100.57\n"
                + "    port: 8443\n"
                + "    password: hy2pw\n"
                + "    sni: hy.example.com\n"
                + "    obfs: salamander\n"
                + "    obfs-password: salpw\n"
                + "  - name: Clash-WG\n"
                + "    type: wireguard\n"
                + "    ip: 10.9.0.2\n"
                + "    private-key: privK\n"
                + "    peers:\n"
                + "      - server: 198.51.100.59\n"
                + "        port: 51820\n"
                + "        public-key: peerPubK\n"
                + "        pre-shared-key: peerPsk\n";

        List<OutboundNode> nodes = SubscriptionParser.parse(yaml.getBytes(StandardCharsets.UTF_8));
        assertEquals(5, nodes.size());
        assertEquals("Clash-VLESS", nodes.get(0).getDisplayName());
        assertEquals(OutboundNode.Transport.HTTPUPGRADE, nodes.get(0).getTransport());
        assertEquals("Clash-XHTTP", nodes.get(1).getDisplayName());
        assertEquals("stream-one", nodes.get(1).getXhttpMode());
        assertTrue(nodes.get(1).getXhttpExtraJson().contains("xPaddingBytes"));
        assertFalse(nodes.get(1).getXhttpExtraJson().contains("downloadSettings"));
        assertEquals("Clash-Insecure", nodes.get(2).getDisplayName());
        assertTrue(nodes.get(2).isAllowInsecure());
        assertEquals("Clash-HY2", nodes.get(3).getDisplayName());
        assertEquals("Clash-WG", nodes.get(4).getDisplayName());
        assertEquals("peerPsk", nodes.get(4).getPreSharedKey());

        String aliasBomb = ""
                + "proxies:\n"
                + "  - &a {name: n1, type: trojan, server: 198.51.100.1, port: 443, password: p}\n"
                + "  - *a\n";
        assertThrows(IllegalArgumentException.class,
                () -> SubscriptionParser.parse(aliasBomb.getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    public void parse_rejectsOversizedPayloadAllowInsecureSsrfAndInvalidCandidateFields() {
        byte[] oversized = new byte[2 * 1024 * 1024 + 1];
        assertThrows(IllegalArgumentException.class, () -> SubscriptionParser.parse(oversized));

        String badVmessAid = Base64Compat.encode(
                ("{\"v\":\"2\",\"ps\":\"BadAid\",\"add\":\"198.51.100.10\",\"port\":443,"
                        + "\"id\":\"550e8400-e29b-41d4-a716-446655440000\",\"aid\":64,\"net\":\"tcp\",\"tls\":\"tls\"}")
                        .getBytes(StandardCharsets.UTF_8));

        String badNodes = ""
                + "vless://550e8400-e29b-41d4-a716-446655440000@127.0.0.1:443?security=tls#Loopback4\n"
                + "vless://550e8400-e29b-41d4-a716-446655440000@[::1]:443?security=tls#Loopback6\n"
                + "vless://550e8400-e29b-41d4-a716-446655440000@localhost:443?security=tls#Localhost\n"
                + "vless://550e8400-e29b-41d4-a716-446655440000@printer.local:443?security=tls#DotLocal\n"
                + "vless://550e8400-e29b-41d4-a716-446655440000@router:443?security=tls#SingleLabel\n"
                + "vless://550e8400-e29b-41d4-a716-446655440000@nas.home.arpa:443?security=tls#HomeArpa\n"
                + "vless://550e8400-e29b-41d4-a716-446655440000@0x7f.0x0.0x0.0x1:443?security=tls#DottedHex\n"
                + "vless://550e8400-e29b-41d4-a716-446655440000@[64:ff9b::127.0.0.1]:443?security=tls#Nat64Loopback\n"
                + "vless://550e8400-e29b-41d4-a716-446655440000@[2002:7f00:0001::1]:443?security=tls#SixToFourLoopback\n"
                + "vless://550e8400-e29b-41d4-a716-446655440000@10.0.0.5:443?security=tls#RFC1918_10\n"
                + "vless://550e8400-e29b-41d4-a716-446655440000@172.16.0.5:443?security=tls#RFC1918_172\n"
                + "vless://550e8400-e29b-41d4-a716-446655440000@192.168.1.1:443?security=tls#RFC1918_192\n"
                + "vless://550e8400-e29b-41d4-a716-446655440000@169.254.169.254:443?security=tls#LinkLocal4\n"
                + "vless://550e8400-e29b-41d4-a716-446655440000@[fe80::1]:443?security=tls#LinkLocal6\n"
                + "vless://550e8400-e29b-41d4-a716-446655440000@100.64.0.1:443?security=tls#CGNAT\n"
                + "vless://550e8400-e29b-41d4-a716-446655440000@[fc00::1]:443?security=tls#ULA6\n"
                + "vless://550e8400-e29b-41d4-a716-446655440000@0.0.0.0:443?security=tls#Wildcard4\n"
                + "vless://550e8400-e29b-41d4-a716-446655440000@[::]:443?security=tls#Wildcard6\n"
                + "vless://550e8400-e29b-41d4-a716-446655440000@198.51.100.10:0?security=tls#BadPort0\n"
                + "vless://550e8400-e29b-41d4-a716-446655440000@198.51.100.10:70000?security=tls#BadPort70000\n"
                + "vless://550e8400-e29b-41d4-a716-446655440000@198.51.100.10:443?security=reality&pbk=" + VALID_32B_PBK_URL + "&sid=zzzz#NonHexShortId\n"
                + "vless://550e8400-e29b-41d4-a716-446655440000@198.51.100.10:443?security=reality&pbk=" + VALID_32B_PBK_URL + "&sid=0123456789abcdef0#TooLongShortId\n"
                + "vless://550e8400-e29b-41d4-a716-446655440000@198.51.100.10:443?security=reality&pbk=tooShort&sid=ab12#ShortPbk\n"
                + "vless://550e8400-e29b-41d4-a716-446655440000@198.51.100.10:443?type=ws&security=tls&flow=xtls-rprx-vision#FlowOnWs\n"
                + "vmess://" + badVmessAid + "\n";

        List<OutboundNode> nodes = SubscriptionParser.parse(badNodes.getBytes(StandardCharsets.UTF_8));
        assertTrue(nodes.isEmpty());

        assertTrue(OutboundNodeValidator.isForbiddenTargetHost("0x7f.0x0.0x0.0x1"));
        assertTrue(OutboundNodeValidator.isForbiddenTargetHost("0x7f.0x1"));
        assertTrue(OutboundNodeValidator.isForbiddenTargetHost("router"));
        assertTrue(OutboundNodeValidator.isForbiddenTargetHost("home.arpa"));
        assertTrue(OutboundNodeValidator.isForbiddenTargetHost("db.internal"));
        assertTrue(OutboundNodeValidator.isForbiddenTargetHost("printer.lan"));
        assertTrue(OutboundNodeValidator.isForbiddenTargetHost("64:ff9b::127.0.0.1"));
        assertTrue(OutboundNodeValidator.isForbiddenTargetHost("2002:7f00:0001::1"));
        assertFalse(OutboundNodeValidator.isForbiddenTargetHost("64:ff9b::198.51.100.1"));
        assertFalse(OutboundNodeValidator.isForbiddenTargetHost("2002:c633:6401::1"));
        assertFalse(OutboundNodeValidator.isForbiddenTargetHost("vpn.xn--p1ai"));

        OutboundNode upperHost = OutboundNode.builder()
                .displayName("NodeUpper")
                .protocol(OutboundNode.Protocol.VLESS)
                .host("DE1.Example.COM")
                .port(443)
                .credential("550e8400-e29b-41d4-a716-446655440000")
                .build();
        OutboundNode lowerHost = OutboundNode.builder()
                .displayName("NodeLower")
                .protocol(OutboundNode.Protocol.VLESS)
                .host("de1.example.com")
                .port(443)
                .credential("550e8400-e29b-41d4-a716-446655440000")
                .build();
        assertEquals(lowerHost.getId(), upperHost.getId());
    }

    @Test
    public void parse_emptyXhttpExtraOddShortIdAndAllowInsecurePolicy() {
        String sub = ""
                + "vless://550e8400-e29b-41d4-a716-446655440000@198.51.100.10:443"
                + "?type=xhttp&security=reality&sni=www.example.com&fp=chrome&pbk=" + VALID_32B_PBK_URL
                + "&sid=abc&allowInsecure=1&extra=#XhttpEmptyExtra\n"
                + "vless://550e8400-e29b-41d4-a716-446655440001@198.51.100.11:443?security=tls&allowInsecure=1#TlsInsecure\n"
                + "hy2://pass@198.51.100.12:8443?insecure=1#Hy2Insecure\n";

        List<OutboundNode> nodes = SubscriptionParser.parse(sub.getBytes(StandardCharsets.UTF_8));
        assertEquals(3, nodes.size());

        OutboundNode realityNode = nodes.get(0);
        assertEquals(OutboundNode.Transport.XHTTP, realityNode.getTransport());
        assertEquals("abc", realityNode.getRealityShortId());
        assertEquals(null, realityNode.getXhttpExtraJson());
        assertFalse("allowInsecure must be forced false on REALITY", realityNode.isAllowInsecure());

        assertTrue(nodes.get(1).isAllowInsecure());
        assertTrue(nodes.get(2).isAllowInsecure());
    }

    @Test
    public void parse_singboxJsonSubscription() {
        String singboxJson = "{"
                + "\"outbounds\":["
                + "  {\"type\":\"direct\",\"tag\":\"direct\"},"
                + "  {\"type\":\"selector\",\"tag\":\"proxy\",\"outbounds\":[\"SB-VLESS\"]},"
                + "  {\"type\":\"vless\",\"tag\":\"SB-VLESS\",\"server\":\"198.51.100.80\",\"server_port\":443,"
                + "   \"uuid\":\"550e8400-e29b-41d4-a716-446655440000\",\"flow\":\"xtls-rprx-vision\","
                + "   \"tls\":{\"enabled\":true,\"server_name\":\"sb.example.com\",\"insecure\":true,"
                + "   \"utls\":{\"enabled\":true,\"fingerprint\":\"chrome\"},"
                + "   \"reality\":{\"enabled\":true,\"public_key\":\"" + VALID_32B_PBK_URL + "\",\"short_id\":\"1a\"}}},"
                + "  {\"type\":\"hysteria2\",\"tag\":\"SB-HY2\",\"server\":\"198.51.100.81\",\"server_port\":8443,"
                + "   \"password\":\"hyPw\",\"up_mbps\":50,\"down_mbps\":120,"
                + "   \"obfs\":{\"type\":\"salamander\",\"password\":\"salPw\"},"
                + "   \"server_ports\":[\"20000:25000\"],\"hop_interval\":\"30s\","
                + "   \"tls\":{\"enabled\":true,\"server_name\":\"hy.example.com\",\"alpn\":[\"h3\"],\"insecure\":false}},"
                + "  {\"type\":\"trojan\",\"tag\":\"SB-WS\",\"server\":\"198.51.100.82\",\"server_port\":443,"
                + "   \"password\":\"trPw\",\"transport\":{\"type\":\"ws\",\"path\":\"/ws\",\"headers\":{\"Host\":\"ws.example.com\"}},"
                + "   \"tls\":{\"enabled\":true,\"server_name\":\"ws.example.com\"}},"
                + "  {\"type\":\"shadowsocks\",\"tag\":\"SB-SS\",\"server\":\"198.51.100.83\",\"server_port\":8388,"
                + "   \"method\":\"aes-256-gcm\",\"password\":\"ssPw\"},"
                + "  {\"type\":\"vmess\",\"tag\":\"SB-VMESS\",\"server\":\"198.51.100.84\",\"server_port\":443,"
                + "   \"uuid\":\"550e8400-e29b-41d4-a716-446655440010\",\"security\":\"auto\",\"alter_id\":0,"
                + "   \"transport\":{\"type\":\"grpc\",\"service_name\":\"grpcSvc\"},"
                + "   \"tls\":{\"enabled\":true,\"server_name\":\"vm.example.com\"}},"
                + "  {\"type\":\"wireguard\",\"tag\":\"SB-WG\",\"server\":\"198.51.100.85\",\"server_port\":51820,"
                + "   \"private_key\":\"privK\",\"peer_public_key\":\"pubK\",\"local_address\":[\"10.0.0.2/32\"],\"mtu\":1400,\"reserved\":[1,2,3]}"
                + "]"
                + "}";

        List<OutboundNode> nodes = SubscriptionParser.parse(singboxJson.getBytes(StandardCharsets.UTF_8));
        assertEquals(6, nodes.size());

        OutboundNode vless = nodes.get(0);
        assertEquals("SB-VLESS", vless.getDisplayName());
        assertEquals(OutboundNode.Security.REALITY, vless.getSecurity());
        assertFalse(vless.isAllowInsecure());
        assertEquals("xtls-rprx-vision", vless.getFlow());
        assertEquals("chrome", vless.getFingerprint());
        assertEquals("1a", vless.getRealityShortId());

        OutboundNode hy2 = nodes.get(1);
        assertEquals(OutboundNode.Protocol.HYSTERIA2, hy2.getProtocol());
        assertEquals("salamander", hy2.getObfsType());
        assertEquals(50, hy2.getUpMbps());
        assertEquals(120, hy2.getDownMbps());
        assertEquals(30, hy2.getHopInterval());

        OutboundNode trojan = nodes.get(2);
        assertEquals(OutboundNode.Transport.WS, trojan.getTransport());
        assertEquals("/ws", trojan.getPath());
        assertEquals("ws.example.com", trojan.getHostHeader());

        assertEquals(OutboundNode.Protocol.SHADOWSOCKS, nodes.get(3).getProtocol());
        assertEquals(OutboundNode.Transport.GRPC, nodes.get(4).getTransport());
        assertEquals("grpcSvc", nodes.get(4).getServiceName());
        assertEquals(OutboundNode.Protocol.WIREGUARD, nodes.get(5).getProtocol());
        assertEquals(Arrays.asList(1, 2, 3), nodes.get(5).getReserved());
    }

    @Test
    public void parse_mixedSubscriptionLinesAndBase64WithComments() {
        String mixed = ""
                + "#profile-title: base64:TXlQcm9maWxl\n"
                + "#subscription-userinfo: upload=0; download=0; total=100\n"
                + "<div>vless://550e8400-e29b-41d4-a716-446655440000@198.51.100.10:443?security=tls&sni=a.example.com#NodeA</div>\n"
                + "random informational line without proxy\n"
                + "trojan://pw123@198.51.100.11:443?sni=b.example.com#NodeB\n";
        List<OutboundNode> directMixed = SubscriptionParser.parse(mixed.getBytes(StandardCharsets.UTF_8));
        assertEquals(2, directMixed.size());
        assertEquals("NodeA", directMixed.get(0).getDisplayName());
        assertEquals("NodeB", directMixed.get(1).getDisplayName());

        String b64Mixed = Base64Compat.encode(mixed.getBytes(StandardCharsets.UTF_8));
        List<OutboundNode> decodedMixed = SubscriptionParser.parse(b64Mixed.getBytes(StandardCharsets.UTF_8));
        assertEquals(2, decodedMixed.size());
    }

    @Test
    public void validator_rejectsUnencryptedVlessTrojanWeakVmessAndLegacySsCiphers() {
        OutboundNode vlessNone = OutboundNode.builder()
                .protocol(OutboundNode.Protocol.VLESS)
                .security(OutboundNode.Security.NONE)
                .host("198.51.100.10")
                .port(443)
                .credential("550e8400-e29b-41d4-a716-446655440000")
                .build();
        assertFalse(OutboundNodeValidator.isSafeAndValid(vlessNone));

        OutboundNode trojanNone = OutboundNode.builder()
                .protocol(OutboundNode.Protocol.TROJAN)
                .security(OutboundNode.Security.NONE)
                .host("198.51.100.10")
                .port(443)
                .credential("secret")
                .build();
        assertFalse(OutboundNodeValidator.isSafeAndValid(trojanNone));

        for (String badVmessCipher : Arrays.asList("none", "NONE", "zero", "Zero")) {
            OutboundNode vmessWeak = OutboundNode.builder()
                    .protocol(OutboundNode.Protocol.VMESS)
                    .security(OutboundNode.Security.TLS)
                    .host("198.51.100.10")
                    .port(443)
                    .credential("550e8400-e29b-41d4-a716-446655440000")
                    .cipher(badVmessCipher)
                    .build();
            assertFalse(OutboundNodeValidator.isSafeAndValid(vmessWeak));
        }

        for (String badSsCipher : Arrays.asList("rc4-md5", "aes-128-cfb", "none")) {
            OutboundNode ssWeak = OutboundNode.builder()
                    .protocol(OutboundNode.Protocol.SHADOWSOCKS)
                    .host("198.51.100.10")
                    .port(8388)
                    .credential("pass")
                    .cipher(badSsCipher)
                    .build();
            assertFalse(OutboundNodeValidator.isSafeAndValid(ssWeak));
        }

        for (String goodSsCipher : Arrays.asList(
                "aes-128-gcm",
                "AES-256-GCM",
                "chacha20-ietf-poly1305",
                "xchacha20-ietf-poly1305",
                "2022-blake3-aes-128-gcm",
                "2022-blake3-aes-256-gcm",
                "2022-blake3-chacha20-poly1305"
        )) {
            OutboundNode ssGood = OutboundNode.builder()
                    .protocol(OutboundNode.Protocol.SHADOWSOCKS)
                    .host("198.51.100.10")
                    .port(8388)
                    .credential("pass")
                    .cipher(goodSsCipher)
                    .build();
            assertTrue("Expected AEAD/SS2022 cipher accepted: " + goodSsCipher,
                    OutboundNodeValidator.isSafeAndValid(ssGood));
        }
    }

    @Test
    public void sanitizeXhttpExtra_rejectsCrlfOversizedTooManyEntriesAndDeepNesting() {
        assertEquals(null, SubscriptionParser.sanitizeXhttpExtra(
                "{\"headers\":{\"X-Test\":\"ok\\r\\nInjected: 1\"}}"));
        assertEquals(null, SubscriptionParser.sanitizeXhttpExtra(
                "{\"headers\":{\"Bad\\nKey\":\"val\"}}"));
        assertEquals(null, SubscriptionParser.sanitizeXhttpExtra(
                "{\"xPaddingBytes\":\"100\\u0000200\"}"));

        StringBuilder big = new StringBuilder("{\"xPaddingBytes\":\"");
        for (int i = 0; i < 8200; i++) {
            big.append('a');
        }
        big.append("\"}");
        assertEquals(null, SubscriptionParser.sanitizeXhttpExtra(big.toString()));

        StringBuilder tooManyHeaders = new StringBuilder("{\"headers\":{");
        for (int i = 0; i < 33; i++) {
            if (i > 0) {
                tooManyHeaders.append(',');
            }
            tooManyHeaders.append("\"H").append(i).append("\":\"v\"");
        }
        tooManyHeaders.append("}}");
        assertEquals(null, SubscriptionParser.sanitizeXhttpExtra(tooManyHeaders.toString()));

        assertEquals(null, SubscriptionParser.sanitizeXhttpExtra(
                "{\"xmux\":{\"a\":{\"b\":{\"c\":1}}}}"));

        assertNotNull(SubscriptionParser.sanitizeXhttpExtra(
                "{\"xmux\":{\"maxConcurrency\":16,\"nested\":{\"k\":\"v\"},\"arr\":[1,2]},\"headers\":{\"X-Ok\":[\"a\",\"b\"]}}"));
    }
}
