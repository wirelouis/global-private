package com.codex.privateloginguard;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpCookie;
import org.springframework.http.ResponseCookie;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilterChain;
import org.springframework.web.util.UriUtils;
import reactor.core.publisher.Mono;
import run.halo.app.plugin.ReactiveSettingFetcher;
import run.halo.app.security.AfterSecurityWebFilter;

@Component
public class PrivateLoginGuardWebFilter implements AfterSecurityWebFilter {

    private static final URI LOGIN_URI = URI.create("/login");
    private static final String LOGIN_REDIRECT_URI_PARAM = "redirect_uri";
    static final String RETURN_TO_COOKIE_NAME = "global-private-return-to";
    private static final Duration RETURN_TO_COOKIE_MAX_AGE = Duration.ofMinutes(10);

    private final ReactiveSettingFetcher settingFetcher;

    public PrivateLoginGuardWebFilter(ReactiveSettingFetcher settingFetcher) {
        this.settingFetcher = settingFetcher;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        return settingFetcher.fetch(PrivateLoginGuardSettings.GROUP, PrivateLoginGuardSettings.class)
            .defaultIfEmpty(PrivateLoginGuardSettings.defaults())
            .flatMap(settings -> filterBySettings(exchange, chain, settings));
    }

    private Mono<Void> filterBySettings(
        ServerWebExchange exchange,
        WebFilterChain chain,
        PrivateLoginGuardSettings settings
    ) {
        boolean apiRequest = PrivateLoginGuardAccessPolicy.isApiRequest(exchange.getRequest());
        Mono<Authentication> authenticationMono = resolveAuthenticatedPrincipal(exchange).cache();
        if (!settings.enabled()) {
            return chain.filter(exchange);
        }

        if (exchange.getResponse().isCommitted()) {
            return Mono.empty();
        }

        return restoreOriginalTargetIfNeeded(exchange, chain, settings, authenticationMono)
            .switchIfEmpty(Mono.defer(() -> resolveRequestAction(exchange, chain, settings, authenticationMono, apiRequest)))
            .flatMap(mono -> mono);
    }

    private Mono<Authentication> resolveAuthenticatedPrincipal(ServerWebExchange exchange) {
        Mono<Authentication> principalAuthentication = exchange.getPrincipal()
            .ofType(Authentication.class)
            .filter(this::isAuthenticatedAuthentication);

        Mono<Authentication> securityContextAuthentication = ReactiveSecurityContextHolder.getContext()
            .map(SecurityContext::getAuthentication)
            .filter(this::isAuthenticatedAuthentication);

        return principalAuthentication.switchIfEmpty(securityContextAuthentication);
    }

    private Mono<Void> handleAuthenticated(
        ServerWebExchange exchange,
        WebFilterChain chain,
        PrivateLoginGuardSettings settings,
        Authentication authentication
    ) {
        if (!settings.isUsernameAllowed(authentication.getName())) {
            return denyAccess(exchange);
        }

        return chain.filter(exchange);
    }

    private Mono<Mono<Void>> restoreOriginalTargetIfNeeded(
        ServerWebExchange exchange,
        WebFilterChain chain,
        PrivateLoginGuardSettings settings,
        Mono<Authentication> authenticationMono
    ) {
        if (!PrivateLoginGuardAccessPolicy.isNavigablePageRequest(exchange.getRequest())) {
            return Mono.empty();
        }

        String savedReturnTo = readReturnToCookie(exchange);
        if (savedReturnTo == null || savedReturnTo.isBlank()) {
            return Mono.empty();
        }

        return authenticationMono
            .flatMap(currentAuthentication -> {
                if (!settings.isUsernameAllowed(currentAuthentication.getName())) {
                    return Mono.just(denyAccess(exchange));
                }

                String currentReturnTo = buildReturnTo(exchange);
                clearReturnToCookie(exchange);

                if (savedReturnTo.equals(currentReturnTo)) {
                    return Mono.just(chain.filter(exchange));
                }

                try {
                    return Mono.just(redirect(exchange, URI.create(savedReturnTo)));
                } catch (IllegalArgumentException ex) {
                    return Mono.just(chain.filter(exchange));
                }
            });
    }

    private Mono<Mono<Void>> resolveRequestAction(
        ServerWebExchange exchange,
        WebFilterChain chain,
        PrivateLoginGuardSettings settings,
        Mono<Authentication> authenticationMono,
        boolean apiRequest
    ) {
        boolean publicRequest = PrivateLoginGuardRequestRules.isPublicRequest(exchange.getRequest());
        return authenticationMono
            .map(currentAuthentication -> handleAuthenticated(exchange, chain, settings, currentAuthentication))
            .switchIfEmpty(Mono.fromSupplier(() -> {
                if (publicRequest) {
                    return chain.filter(exchange);
                }

                return handleAnonymous(exchange, apiRequest);
            }));
    }

    private Mono<Void> handleAnonymous(ServerWebExchange exchange, boolean apiRequest) {
        if (apiRequest || !isPageNavigation(exchange.getRequest().getMethod())) {
            return unauthorized(exchange);
        }
        return redirectToLogin(exchange);
    }

    private boolean isPageNavigation(HttpMethod method) {
        return method != null && (HttpMethod.GET.equals(method) || HttpMethod.HEAD.equals(method));
    }

    private Mono<Void> redirectToLogin(ServerWebExchange exchange) {
        String returnTo = buildReturnTo(exchange);
        exchange.getResponse().addCookie(ResponseCookie.from(RETURN_TO_COOKIE_NAME, encodeReturnTo(returnTo))
            .path("/")
            .httpOnly(true)
            .sameSite("Lax")
            .maxAge(RETURN_TO_COOKIE_MAX_AGE)
            .build());
        return redirect(exchange, buildLoginUri(returnTo));
    }

    private URI buildLoginUri(String returnTo) {
        String encodedReturnTo = UriUtils.encodeQueryParam(returnTo, StandardCharsets.UTF_8);
        return URI.create(LOGIN_URI + "?" + LOGIN_REDIRECT_URI_PARAM + "=" + encodedReturnTo);
    }

    private String buildReturnTo(ServerWebExchange exchange) {
        String path = PrivateLoginGuardAccessPolicy.normalizePath(exchange.getRequest().getURI().getRawPath());
        String query = exchange.getRequest().getURI().getRawQuery();
        if (query == null || query.isBlank()) {
            return path;
        }
        return path + "?" + query;
    }

    private String encodeReturnTo(String returnTo) {
        return Base64.getUrlEncoder()
            .withoutPadding()
            .encodeToString(returnTo.getBytes(StandardCharsets.UTF_8));
    }

    private String readReturnToCookie(ServerWebExchange exchange) {
        HttpCookie cookie = exchange.getRequest().getCookies().getFirst(RETURN_TO_COOKIE_NAME);
        if (cookie == null || cookie.getValue().isBlank()) {
            return null;
        }

        try {
            return new String(Base64.getUrlDecoder().decode(cookie.getValue()), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    private void clearReturnToCookie(ServerWebExchange exchange) {
        exchange.getResponse().addCookie(ResponseCookie.from(RETURN_TO_COOKIE_NAME, "")
            .path("/")
            .httpOnly(true)
            .sameSite("Lax")
            .maxAge(Duration.ZERO)
            .build());
    }

    private Mono<Void> redirect(ServerWebExchange exchange, URI location) {
        exchange.getResponse().setStatusCode(HttpStatus.FOUND);
        exchange.getResponse().getHeaders().setLocation(location);
        return exchange.getResponse().setComplete();
    }

    private Mono<Void> unauthorized(ServerWebExchange exchange) {
        exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
        return exchange.getResponse().setComplete();
    }

    private boolean isAuthenticatedAuthentication(Authentication authentication) {
        return authentication != null
            && authentication.isAuthenticated()
            && !"anonymousUser".equalsIgnoreCase(authentication.getName());
    }

    private Mono<Void> denyAccess(ServerWebExchange exchange) {
        exchange.getResponse().setStatusCode(HttpStatus.FORBIDDEN);
        return exchange.getResponse().setComplete();
    }
}
