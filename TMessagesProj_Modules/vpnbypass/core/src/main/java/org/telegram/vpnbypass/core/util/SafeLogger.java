package org.telegram.vpnbypass.core.util;

import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Redacting logger utility that strips proxy URIs, subscription URLs, UUIDs,
 * long hex/base64 secrets, and non-loopback IP addresses before emitting logs.
 */
public final class SafeLogger {

    public interface Sink {
        void log(String level, String tag, String message, Throwable throwable);
    }

    private static final Sink NOOP_SINK = (level, tag, message, throwable) -> {
    };

    private static final Pattern PROXY_URI_PATTERN = Pattern.compile(
            "(?i)\\b(vless|vmess|hy2|hysteria2|trojan|ss|wireguard|tgvpn)://[^\\s\"']+"
    );

    private static final Pattern HTTP_URL_PATTERN = Pattern.compile(
            "(?i)https?://[^\\s\"']+"
    );

    private static final Pattern UUID_PATTERN = Pattern.compile(
            "\\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\\b"
    );

    private static final Pattern LONG_SECRET_PATTERN = Pattern.compile(
            "(?<=[:=\\s]|^)[A-Za-z0-9_+/\\-]{32,}={0,2}(?=$|[\\s,;'\")\\]])"
    );

    private static final Pattern BRACKETED_IPV6_PATTERN = Pattern.compile(
            "\\[([0-9a-fA-F:]*:[0-9a-fA-F:.]*)\\]"
    );

    private static final Pattern UNBRACKETED_IPV6_PATTERN = Pattern.compile(
            "(?<![0-9a-fA-F:])(?:"
                    + "(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}"
                    + "|(?:[0-9a-fA-F]{1,4}:){1,7}:"
                    + "|:(?::[0-9a-fA-F]{1,4}){1,7}"
                    + "|(?:[0-9a-fA-F]{1,4}:){1,6}:(?:[0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F]{1,4}"
                    + ")(?![0-9a-fA-F:])"
    );

    private static final Pattern IPV4_PATTERN = Pattern.compile(
            "\\b(?:(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\b"
    );

    private static volatile Sink sink = NOOP_SINK;

    private SafeLogger() {
    }

    public static void setSink(Sink newSink) {
        sink = newSink != null ? newSink : NOOP_SINK;
    }

    public static void info(String tag, String msg) {
        sink.log("INFO", tag, redact(msg), null);
    }

    public static void warn(String tag, String msg) {
        sink.log("WARN", tag, redact(msg), null);
    }

    public static void error(String tag, String msg, Throwable t) {
        String fullMsg = redact(msg) + (t != null ? " | " + redactThrowable(t) : "");
        sink.log("ERROR", tag, fullMsg, null);
    }

    public static String redactThrowable(Throwable t) {
        if (t == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        Throwable cur = t;
        int depth = 0;
        while (cur != null && depth < 6) {
            if (depth > 0) {
                sb.append(" <- ");
            }
            sb.append(cur.getClass().getSimpleName())
                    .append(": ")
                    .append(redact(cur.getMessage()));
            cur = cur.getCause();
            depth++;
        }
        return sb.toString();
    }

    public static String redact(String message) {
        if (message == null) {
            return "";
        }
        String result = redactProxyUris(message);
        result = redactSubscriptionUrls(result);
        result = UUID_PATTERN.matcher(result).replaceAll("[REDACTED_UUID]");
        result = LONG_SECRET_PATTERN.matcher(result).replaceAll("[REDACTED_SECRET]");
        result = redactIpv6(result);
        result = redactIpv4(result);
        return result;
    }

    private static String redactProxyUris(String input) {
        Matcher m = PROXY_URI_PATTERN.matcher(input);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            String scheme = m.group(1);
            m.appendReplacement(sb, Matcher.quoteReplacement(scheme + "://[REDACTED]"));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private static String redactSubscriptionUrls(String input) {
        Matcher m = HTTP_URL_PATTERN.matcher(input);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            String url = m.group();
            String lower = url.toLowerCase(Locale.ROOT);
            int schemeEnd = url.indexOf("://");
            int hostStart = schemeEnd >= 0 ? schemeEnd + 3 : 0;
            int slashIdx = url.indexOf('/', hostStart);
            int queryIdx = url.indexOf('?', hostStart);
            boolean hasNonRootPathOrQuery = queryIdx >= 0
                    || (slashIdx >= 0 && slashIdx < url.length() - 1);
            if (hasNonRootPathOrQuery
                    || lower.contains("/sub/")
                    || lower.contains("subscribe")
                    || lower.contains("token=")) {
                m.appendReplacement(sb, "[REDACTED_URL]");
            } else {
                m.appendReplacement(sb, Matcher.quoteReplacement(url));
            }
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private static String redactIpv6(String input) {
        Matcher bracketed = BRACKETED_IPV6_PATTERN.matcher(input);
        StringBuilder sb = new StringBuilder();
        while (bracketed.find()) {
            String inner = bracketed.group(1);
            if (isLoopbackIpv6(inner)) {
                bracketed.appendReplacement(sb, Matcher.quoteReplacement("[" + inner + "]"));
            } else {
                bracketed.appendReplacement(sb, "[REDACTED_IP]");
            }
        }
        bracketed.appendTail(sb);

        Matcher unbracketed = UNBRACKETED_IPV6_PATTERN.matcher(sb.toString());
        StringBuilder out = new StringBuilder();
        while (unbracketed.find()) {
            String addr = unbracketed.group();
            if (isLoopbackIpv6(addr)) {
                unbracketed.appendReplacement(out, Matcher.quoteReplacement(addr));
            } else {
                unbracketed.appendReplacement(out, "[REDACTED_IP]");
            }
        }
        unbracketed.appendTail(out);
        return out.toString();
    }

    private static String redactIpv4(String input) {
        Matcher m = IPV4_PATTERN.matcher(input);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            String ip = m.group();
            if ("127.0.0.1".equals(ip) || "0.0.0.0".equals(ip)) {
                m.appendReplacement(sb, Matcher.quoteReplacement(ip));
            } else {
                m.appendReplacement(sb, "[REDACTED_IP]");
            }
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private static boolean isLoopbackIpv6(String addr) {
        return "::1".equals(addr) || "0:0:0:0:0:0:0:1".equals(addr);
    }
}
