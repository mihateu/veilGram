package org.telegram.vpnbypass;

import android.content.Context;

import androidx.webkit.ProxyConfig;
import androidx.webkit.ProxyController;
import androidx.webkit.WebViewFeature;

import org.telegram.vpnbypass.core.parser.OutboundNodeValidator;
import org.telegram.vpnbypass.core.security.SessionCredentials;
import org.telegram.vpnbypass.core.util.SafeLogger;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;
import java.util.concurrent.Executor;

/**
 * Configures Android WebView proxy overrides via {@code androidx.webkit.ProxyController}
 * and handles HTTP proxy authentication against the ephemeral loopback HTTP inbound.
 */
public final class WebViewProxyBridge {

    public interface AuthProceedCallback {
        void proceed(String username, String password);
    }

    private static final String TAG = "WebViewProxyBridge";
    private static final Executor DIRECT_EXECUTOR = Runnable::run;

    private WebViewProxyBridge() {
    }

    public static boolean isSupported() {
        try {
            return WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE);
        } catch (Throwable t) {
            SafeLogger.warn(TAG, "WebView PROXY_OVERRIDE feature check failed");
            return false;
        }
    }

    public static void applyHttpProxy(Context context, SessionCredentials creds) {
        if (context == null || creds == null || creds.getHttpPort() <= 0) {
            return;
        }
        applyProxyRule("http://" + creds.getHost() + ":" + creds.getHttpPort());
    }

    public static void applyFailClosed(Context context) {
        if (context == null) {
            return;
        }
        applyProxyRule("http://127.0.0.1:9");
    }

    public static void clearProxyOverride(Context context) {
        if (context == null || !isSupported()) {
            return;
        }
        try {
            ProxyController.getInstance().clearProxyOverride(DIRECT_EXECUTOR, () -> {
            });
        } catch (Throwable t) {
            SafeLogger.error(TAG, "Failed to clear WebView proxy override", t);
        }
    }

    public static boolean handleHttpAuth(
            String host,
            SessionCredentials activeCreds,
            AuthProceedCallback callback
    ) {
        return handleHttpAuth(host, null, activeCreds, callback);
    }

    public static boolean handleHttpAuth(
            String host,
            String currentPageUrl,
            SessionCredentials activeCreds,
            AuthProceedCallback callback
    ) {
        if (callback == null || activeCreds == null || activeCreds.getHttpPort() <= 0) {
            return false;
        }
        if (host == null) {
            return false;
        }
        String normalized = host.trim().toLowerCase(Locale.ROOT);
        if (!activeCreds.getHost().equals(normalized)) {
            return false;
        }
        if (currentPageUrl != null && !currentPageUrl.trim().isEmpty()) {
            String pageHost;
            try {
                URI pageUri = new URI(currentPageUrl.trim());
                pageHost = pageUri.getHost();
            } catch (URISyntaxException e) {
                return false;
            }
            if (pageHost == null || pageHost.trim().isEmpty()
                    || OutboundNodeValidator.isForbiddenTargetHost(pageHost)) {
                return false;
            }
        }
        callback.proceed(activeCreds.getUsername(), activeCreds.getPassword());
        return true;
    }

    private static void applyProxyRule(String proxyUrl) {
        if (!isSupported()) {
            return;
        }
        try {
            ProxyConfig config = new ProxyConfig.Builder()
                    .addProxyRule(proxyUrl)
                    .removeImplicitRules()
                    .build();
            ProxyController.getInstance().setProxyOverride(config, DIRECT_EXECUTOR, () -> {
            });
        } catch (Throwable t) {
            SafeLogger.error(TAG, "Failed to apply WebView proxy override", t);
        }
    }
}
