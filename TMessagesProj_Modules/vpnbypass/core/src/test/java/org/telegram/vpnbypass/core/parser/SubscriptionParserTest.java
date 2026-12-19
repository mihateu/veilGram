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

    @Test
    public void parse_vlessAllTransportsAndRealityVision() {
        String payload = ""
                + "vless://550e8400-e29b-41d4-a716-446655440000@198.51.100.10:443"
                + "?type=tcp&security=reality&sni=www.example.com&fp=chrome&pbk=pubKey123&sid=ab12&spx=%2F&flow=xtls-rprx-vision#DE%20Vision\n"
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
        assertEquals("pubKey123", vision.getRealityPublicKey());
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
                + "ss://2022-blake3-aes-128-gcm:c2VydmVyS2V5MTIzNDU2Nw%3D%3D@198.51.100.31:8389#SS-2022\n"
                + "vmess://" + vmessB64 + "\n"
                + "wireguard://privKeyBase64@198.51.100.40:51820?publickey=peerPubKey&presharedkey=pskVal&address=10.7.0.2/32,fd00::2/128&mtu=1280&reserved=1,2,3#WG\n";

        List<OutboundNode> nodes = SubscriptionParser.parse(payload.getBytes(StandardCharsets.UTF_8));
        assertEquals(6, nodes.size());

        OutboundNode hy2 = nodes.get(0);
        assertEquals(OutboundNode.Protocol.HYSTERIA2, hy2.getProtocol());
        assertEquals(OutboundNode.Transport.QUIC_HYSTERIA2, hy2.getTransport());
        assertEquals(OutboundNode.Security.TLS, hy2.getSecurity());
        assertEquals("salamander", hy2.getObfsType());
        assertEquals("20000-30000", hy2.getHopPorts());
        assertTrue(hy2.isUdpCapable());

        OutboundNode trojan = nodes.get(1);
        assertEquals(OutboundNode.Protocol.TROJAN, trojan.getProtocol());
        assertEquals(OutboundNode.Security.TLS, trojan.getSecurity());

        OutboundNode ssClassic = nodes.get(2);
        assertEquals(OutboundNode.Protocol.SHADOWSOCKS, ssClassic.getProtocol());
        assertEquals("aes-256-gcm", ssClassic.getCipher());

        OutboundNode ss2022 = nodes.get(3);
        assertEquals(OutboundNode.Protocol.SHADOWSOCKS, ss2022.getProtocol());
        assertEquals("2022-blake3-aes-128-gcm", ss2022.getCipher());
        assertEquals("c2VydmVyS2V5MTIzNDU2Nw==", ss2022.getCredential());

        OutboundNode vmess = nodes.get(4);
        assertEquals(OutboundNode.Protocol.VMESS, vmess.getProtocol());
        assertEquals(OutboundNode.Transport.WS, vmess.getTransport());
        assertEquals(OutboundNode.Security.TLS, vmess.getSecurity());

        OutboundNode wg = nodes.get(5);
        assertEquals(OutboundNode.Protocol.WIREGUARD, wg.getProtocol());
        assertEquals(OutboundNode.Transport.WIREGUARD_UDP, wg.getTransport());
        assertEquals(1280, wg.getMtu());
        assertEquals(Arrays.asList(1, 2, 3), wg.getReserved());
        assertTrue(wg.isUdpCapable());
    }

    @Test
    public void parse_dirtyBase64_handlesBomCrlfUrlSafeNoPaddingAndSkipsUnsupported() {
        String inner = ""
                + "vless://550e8400-e29b-41d4-a716-446655440000@198.51.100.10:443?type=tcp&security=tls&sni=a.example.com#Valid1\r\n"
                + "tuic://uuid:pass@198.51.100.11:443?alpn=h3#UnsupportedTuic\r\n"
                + "vless://broken-missing-port\r\n"
                + "hy2://secret@198.51.100.12:8443?sni=b.example.com#Valid2\r\n";

        String b64UrlNoPad = Base64Compat.encodeUrlNoPad(inner.getBytes(StandardCharsets.UTF_8));
        // Insert BOM, CRLF, and spaces to simulate dirty Base64 from panels
        String dirty = "\uFEFF" + b64UrlNoPad.substring(0, 20) + "\r\n  " + b64UrlNoPad.substring(20) + " \r\n";

        List<OutboundNode> nodes = SubscriptionParser.parse(dirty.getBytes(StandardCharsets.UTF_8));
        assertEquals(2, nodes.size());
        assertEquals("Valid1", nodes.get(0).getDisplayName());
        assertEquals("Valid2", nodes.get(1).getDisplayName());
    }

    @Test
    public void parse_ipv6AndUrlEncodedXhttpExtraSanitization() {
        String extraJson = "{"
                + "\"xmux\":{\"maxConcurrency\":16},"
                + "\"headers\":{\"X-Custom\":\"1\"},"
                + "\"scMaxEachPostBytes\":1000000,"
                + "\"scMinPostsIntervalMs\":30,"
                + "\"noGRPCHeaders\":true,"
                + "\"xPaddingBytes\":\"100-1000\","
                + "\"downloadSettings\":{\"address\":\"127.0.0.1\",\"port\":8080},"
                + "\"evilUnknown\":{\"cmd\":\"rm -rf\"}"
                + "}";
        String encodedExtra = "%7B%22xmux%22%3A%7B%22maxConcurrency%22%3A16%7D%2C%22headers%22%3A%7B%22X-Custom%22%3A%221%22%7D%2C%22scMaxEachPostBytes%22%3A1000000%2C%22scMinPostsIntervalMs%22%3A30%2C%22noGRPCHeaders%22%3Atrue%2C%22xPaddingBytes%22%3A%22100-1000%22%2C%22downloadSettings%22%3A%7B%22address%22%3A%22127.0.0.1%22%2C%22port%22%3A8080%7D%2C%22evilUnknown%22%3A%7B%22cmd%22%3A%22rm%20-rf%22%7D%7D";
        assertNotNull(extraJson);

        String uri = "vless://550e8400-e29b-41d4-a716-446655440000@[2001:db8::1]:443"
                + "?type=splithttp&security=reality&sni=cdn.example.com&fp=chrome&pbk=pubK&sid=12&spx=%2F"
                + "&path=%2Fapi%2Fv1&mode=stream-up&extra=" + encodedExtra
                + "#Node%202001:db8::1%20550e8400-e29b-41d4-a716-446655440000";

        List<OutboundNode> nodes = SubscriptionParser.parse(uri.getBytes(StandardCharsets.UTF_8));
        assertEquals(1, nodes.size());

        OutboundNode node = nodes.get(0);
        // Surrounding [ ] stripped from IPv6 host
        assertEquals("2001:db8::1", node.getHost());
        assertEquals(OutboundNode.Transport.XHTTP, node.getTransport());
        assertEquals("/api/v1", node.getPath());
        assertEquals("stream-up", node.getXhttpMode());

        // Display name must never contain raw IP or UUID
        assertFalse(node.getDisplayName().contains("2001:db8::1"));
        assertFalse(node.getDisplayName().contains("550e8400-e29b-41d4-a716-446655440000"));

        // toString must redact credentials/secrets
        String str = node.toString();
        assertFalse(str.contains("550e8400-e29b-41d4-a716-446655440000"));
        assertFalse(str.contains("pubK"));

        // Extra JSON must retain only whitelisted keys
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
    public void parse_clashYamlAndRejectsAliasBomb() {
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
                + "      path: /clash\n"
                + "      headers:\n"
                + "        Host: clash.example.com\n"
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
                + "    obfs-password: salpw\n";

        List<OutboundNode> nodes = SubscriptionParser.parse(yaml.getBytes(StandardCharsets.UTF_8));
        assertEquals(2, nodes.size());
        assertEquals("Clash-VLESS", nodes.get(0).getDisplayName());
        assertEquals(OutboundNode.Transport.WS, nodes.get(0).getTransport());
        assertEquals("Clash-HY2", nodes.get(1).getDisplayName());
        assertEquals(OutboundNode.Protocol.HYSTERIA2, nodes.get(1).getProtocol());

        // Alias bomb must be rejected
        String aliasBomb = ""
                + "proxies:\n"
                + "  - &a {name: n1, type: trojan, server: 198.51.100.1, port: 443, password: p}\n"
                + "  - *a\n";
        assertThrows(IllegalArgumentException.class,
                () -> SubscriptionParser.parse(aliasBomb.getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    public void parse_rejectsOversizedPayloadAndRejectsAllowInsecureAndSsrfHosts() {
        byte[] oversized = new byte[2 * 1024 * 1024 + 1];
        assertThrows(IllegalArgumentException.class, () -> SubscriptionParser.parse(oversized));

        String badNodes = ""
                + "vless://550e8400-e29b-41d4-a716-446655440000@198.51.100.10:443?security=tls&allowInsecure=true#Insecure1\n"
                + "hy2://pass@198.51.100.10:443?insecure=1#Insecure2\n"
                + "vless://550e8400-e29b-41d4-a716-446655440000@127.0.0.1:443?security=tls#Loopback4\n"
                + "vless://550e8400-e29b-41d4-a716-446655440000@[::1]:443?security=tls#Loopback6\n"
                + "vless://550e8400-e29b-41d4-a716-446655440000@localhost:443?security=tls#Localhost\n"
                + "vless://550e8400-e29b-41d4-a716-446655440000@printer.local:443?security=tls#DotLocal\n"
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
                + "vless://550e8400-e29b-41d4-a716-446655440000@198.51.100.10:70000?security=tls#BadPort70000\n";

        List<OutboundNode> nodes = SubscriptionParser.parse(badNodes.getBytes(StandardCharsets.UTF_8));
        assertTrue(nodes.isEmpty());

        assertTrue(OutboundNodeValidator.isForbiddenTargetHost("127.0.0.1"));
        assertTrue(OutboundNodeValidator.isForbiddenTargetHost("::1"));
        assertTrue(OutboundNodeValidator.isForbiddenTargetHost("[::1]"));
        assertTrue(OutboundNodeValidator.isForbiddenTargetHost("100.127.255.254"));
        assertTrue(OutboundNodeValidator.isForbiddenTargetHost("fd12:3456::1"));
        assertFalse(OutboundNodeValidator.isForbiddenTargetHost("172.32.0.1"));
        assertFalse(OutboundNodeValidator.isForbiddenTargetHost("100.128.0.1"));
        assertFalse(OutboundNodeValidator.isForbiddenTargetHost("198.51.100.10"));
        assertFalse(OutboundNodeValidator.isForbiddenTargetHost("[2001:db8::1]"));
    }
}
