package com.codex.privateloginguard;

import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.http.HttpMethod;
import org.springframework.http.server.reactive.ServerHttpRequest;

final class PrivateLoginGuardAccessPolicy {

    private static final Set<String> PUBLIC_EXACT_PATHS = Set.of(
        "/error",
        "/favicon.ico",
        "/login",
        "/logout",
        "/robots.txt",
        "/console",
        "/uc"
    );

    private static final Set<String> PUBLIC_PREFIX_PATHS = Set.of(
        "/actuator/",
        "/assets/",
        "/console/assets/",
        "/console/",
        "/apis/api.console.halo.run/",
        "/apis/console.api.",
        "/login/",
        "/logout/",
        "/themes/",
        "/uc/assets/",
        "/uc/",
        "/webjars/",
        "/_nuxt/"
    );

    private static final Pattern STATIC_FILE_PATTERN = Pattern.compile(
        "(?i).+\\.(?:css|js|mjs|map|png|jpe?g|gif|webp|svg|ico|bmp|avif|woff2?|ttf|eot|otf|mp3|mp4|webm|ogg|wav|wasm|webmanifest)$"
    );

    private PrivateLoginGuardAccessPolicy() {
    }

    static boolean isPublicRequest(ServerHttpRequest request) {
        String path = normalizePath(request.getPath().pathWithinApplication().value());
        if (HttpMethod.OPTIONS.equals(request.getMethod())) {
            return true;
        }
        if (PUBLIC_EXACT_PATHS.contains(path)) {
            return true;
        }

        for (String prefix : PUBLIC_PREFIX_PATHS) {
            if (path.startsWith(prefix)) {
                return true;
            }
        }

        if (path.startsWith("/api/") || path.startsWith("/apis/")) {
            return true;
        }

        return STATIC_FILE_PATTERN.matcher(path).matches();
    }

    static boolean isApiRequest(ServerHttpRequest request) {
        String path = normalizePath(request.getPath().pathWithinApplication().value());
        return path.startsWith("/api/") || path.startsWith("/apis/");
    }

    static boolean isStaticAssetRequest(ServerHttpRequest request) {
        String path = normalizePath(request.getPath().pathWithinApplication().value());
        return STATIC_FILE_PATTERN.matcher(path).matches();
    }

    static boolean isNavigablePageRequest(ServerHttpRequest request) {
        if (request.getMethod() != null
            && !(HttpMethod.GET.equals(request.getMethod()) || HttpMethod.HEAD.equals(request.getMethod()))) {
            return false;
        }

        if (isApiRequest(request) || isStaticAssetRequest(request)) {
            return false;
        }

        return true;
    }

    static String normalizePath(String path) {
        if (path == null || path.isBlank()) {
            return "/";
        }

        String normalized = path;
        while (normalized.length() > 1 && normalized.endsWith("/")) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }
        return normalized;
    }
}
