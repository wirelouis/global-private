package com.codex.privateloginguard;

import java.net.URI;
import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpRequest;

final class PrivateLoginGuardAccessPolicy {
    private static final Set<String> AUTH_PATHS = Set.of(
        "/login", "/logout", "/signup", "/system/setup", "/error",
        "/password-reset/email", "/challenges/two-factor/totp",
        "/login/impersonate", "/logout/impersonate"
    );
    private static final Set<String> HEALTH_PATHS = Set.of(
        "/actuator/health", "/actuator/health/readiness", "/actuator/health/liveness"
    );
    private static final Pattern AUTH_ROUTE = Pattern.compile(
        "^/(?:login/social|login/oauth2/code|oauth2/authorization|password-reset/email)/[A-Za-z0-9._~-]+$"
    );
    // These suffixes classify requests only; they never grant anonymous access.
    private static final Pattern NON_PAGE = Pattern.compile(
        "(?i).+\\.(?:css|js|mjs|map|png|jpe?g|gif|webp|svg|ico|bmp|avif|woff2?|ttf|eot|otf|mp3|mp4|webm|ogg|wav|wasm|webmanifest|pdf|zip|xml|json|rss|atom|txt)$"
    );

    private PrivateLoginGuardAccessPolicy() {}

    static boolean isPublicRequest(ServerHttpRequest request) {
        String path = normalizePath(request.getPath().pathWithinApplication().value());
        HttpMethod method = request.getMethod();
        boolean authMethod = HttpMethod.GET.equals(method) || HttpMethod.HEAD.equals(method)
            || HttpMethod.POST.equals(method);
        if (authMethod && (AUTH_PATHS.contains(path) || AUTH_ROUTE.matcher(path).matches())) {
            return true; // Halo still authenticates/authorizes these native endpoints.
        }
        return (HttpMethod.GET.equals(method) || HttpMethod.HEAD.equals(method))
            && HEALTH_PATHS.contains(path);
    }

    static boolean isApiRequest(ServerHttpRequest request) {
        String path = normalizePath(request.getPath().pathWithinApplication().value());
        return path.equals("/api") || path.startsWith("/api/")
            || path.equals("/apis") || path.startsWith("/apis/")
            || path.equals("/actuator") || path.startsWith("/actuator/");
    }

    static boolean isNavigablePageRequest(ServerHttpRequest request) {
        HttpMethod method = request.getMethod();
        String path = normalizePath(request.getPath().pathWithinApplication().value());
        if (!(HttpMethod.GET.equals(method) || HttpMethod.HEAD.equals(method))
            || isApiRequest(request) || NON_PAGE.matcher(path).matches()
            || path.equals("/upload") || path.startsWith("/upload/")) {
            return false;
        }
        var accept = request.getHeaders().getAccept();
        return accept.isEmpty() || accept.stream().anyMatch(type ->
            type.getQualityValue() > 0 && type.isCompatibleWith(MediaType.TEXT_HTML));
    }

    static String safeReturnTarget(URI uri) {
        String raw = uri.getRawPath();
        String decoded = uri.getPath();
        if (raw == null || decoded == null || !raw.startsWith("/") || raw.startsWith("//")
            || !decoded.startsWith("/") || decoded.startsWith("//") || decoded.indexOf('\\') >= 0
            || decoded.chars().anyMatch(Character::isISOControl)) {
            return "/";
        }
        return raw + (uri.getRawQuery() == null ? "" : "?" + uri.getRawQuery());
    }

    static String normalizePath(String path) {
        if (path == null || path.isBlank()) {
            return "/";
        }
        while (path.length() > 1 && path.endsWith("/")) {
            path = path.substring(0, path.length() - 1);
        }
        return path;
    }
}
