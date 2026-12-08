package com.codex.privateloginguard;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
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
@Order(Ordered.HIGHEST_PRECEDENCE)
public class PrivateLoginGuardWebFilter implements AfterSecurityWebFilter {
    private final ReactiveSettingFetcher settingFetcher;

    public PrivateLoginGuardWebFilter(ReactiveSettingFetcher settingFetcher) {
        this.settingFetcher = settingFetcher;
    }

    private enum Access { ALLOW, DENY, ANONYMOUS }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        return Mono.defer(() -> {
            if (exchange.getResponse().isCommitted()) {
                return Mono.empty();
            }
            // Authentication and recovery routes must remain available, even for rejected accounts.
            if (PrivateLoginGuardAccessPolicy.isPublicRequest(exchange.getRequest())) {
                return chain.filter(exchange);
            }

            return settingFetcher.get(PrivateLoginGuardSettings.GROUP)
                .map(PrivateLoginGuardSettings::fromJson)
                .defaultIfEmpty(PrivateLoginGuardSettings.defaults())
                .flatMap(settings -> {
                    if (!settings.enabled()) {
                        return chain.filter(exchange);
                    }
                    // Prevent shared caches from retaining authenticated content or redirects.
                    exchange.getResponse().beforeCommit(() -> {
                        exchange.getResponse().getHeaders().set(HttpHeaders.CACHE_CONTROL, "private, no-store");
                        return Mono.empty();
                    });
                    return resolveAuthentication(exchange)
                        .map(authentication -> isSuperAdmin(authentication)
                            || settings.isUsernameAllowed(authentication.getName())
                            ? Access.ALLOW : Access.DENY)
                        .defaultIfEmpty(Access.ANONYMOUS)
                        .flatMap(access -> switch (access) {
                            case ALLOW -> chain.filter(exchange);
                            case DENY -> respond(exchange, HttpStatus.FORBIDDEN);
                            case ANONYMOUS -> PrivateLoginGuardAccessPolicy.isNavigablePageRequest(exchange.getRequest())
                                ? redirectToLogin(exchange) : respond(exchange, HttpStatus.UNAUTHORIZED);
                        });
                });
        });
    }

    private Mono<Authentication> resolveAuthentication(ServerWebExchange exchange) {
        // The SecurityContext is authoritative; a principal is only a fallback when it is absent.
        return ReactiveSecurityContextHolder.getContext()
            .mapNotNull(SecurityContext::getAuthentication)
            .switchIfEmpty(exchange.getPrincipal().ofType(Authentication.class))
            .filter(this::isAuthenticated);
    }

    private boolean isAuthenticated(Authentication authentication) {
        return authentication.isAuthenticated()
            && !(authentication instanceof AnonymousAuthenticationToken)
            && !"anonymousUser".equalsIgnoreCase(authentication.getName())
            && authentication.getAuthorities().stream().noneMatch(a -> "ROLE_anonymous".equals(a.getAuthority()));
    }

    private boolean isSuperAdmin(Authentication authentication) {
        // Super admins can always recover an invalid whitelist via the native console.
        return authentication.getAuthorities().stream().anyMatch(a -> "ROLE_super-role".equals(a.getAuthority()));
    }

    private Mono<Void> redirectToLogin(ServerWebExchange exchange) {
        String target = PrivateLoginGuardAccessPolicy.safeReturnTarget(exchange.getRequest().getURI());
        // Halo's native /login saves redirect_uri in its server-side request cache. No unsigned
        // client-side return cookie is needed. Encode all reserved characters in the query value.
        String loginPath = exchange.getRequest().getPath().contextPath().value() + "/login";
        URI location = URI.create(loginPath + "?redirect_uri=" + UriUtils.encode(target, StandardCharsets.UTF_8));
        exchange.getResponse().setStatusCode(HttpStatus.FOUND);
        exchange.getResponse().getHeaders().setLocation(location);
        return exchange.getResponse().setComplete();
    }

    private Mono<Void> respond(ServerWebExchange exchange, HttpStatus status) {
        exchange.getResponse().setStatusCode(status);
        return exchange.getResponse().setComplete();
    }
}
