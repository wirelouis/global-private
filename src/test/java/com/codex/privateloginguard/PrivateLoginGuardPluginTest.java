package com.codex.privateloginguard;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpCookie;
import org.springframework.http.ResponseCookie;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.AuthorityUtils;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;
import run.halo.app.plugin.PluginContext;
import run.halo.app.plugin.ReactiveSettingFetcher;

import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class PrivateLoginGuardPluginTest {

    @Mock
    PluginContext context;

    @Mock
    ReactiveSettingFetcher settingFetcher;

    @InjectMocks
    PrivateLoginGuardPlugin plugin;

    @Test
    void pluginLifecycleIsSafe() {
        plugin.start();
        plugin.stop();
    }

    @Test
    void publicRequestsAreAllowed() {
        assertThat(PrivateLoginGuardAccessPolicy.isPublicRequest(MockServerHttpRequest.get("/login").build()))
            .isTrue();
        assertThat(PrivateLoginGuardAccessPolicy.isPublicRequest(MockServerHttpRequest.get("/login/assets/app.css").build()))
            .isTrue();
        assertThat(PrivateLoginGuardAccessPolicy.isPublicRequest(MockServerHttpRequest.options("/api/v1alpha1/posts").build()))
            .isTrue();
        assertThat(PrivateLoginGuardAccessPolicy.isPublicRequest(MockServerHttpRequest.get("/themes/default/assets/app.css").build()))
            .isTrue();
        assertThat(PrivateLoginGuardAccessPolicy.isPublicRequest(MockServerHttpRequest.get("/console").build()))
            .isTrue();
        assertThat(PrivateLoginGuardAccessPolicy.isPublicRequest(MockServerHttpRequest.get("/apis/api.console.halo.run/v1alpha1/users/-").build()))
            .isTrue();
        assertThat(PrivateLoginGuardAccessPolicy.isPublicRequest(MockServerHttpRequest.get("/uc").build()))
            .isTrue();
        assertThat(PrivateLoginGuardAccessPolicy.isPublicRequest(MockServerHttpRequest.get("/actuator/health/readiness").build()))
            .isTrue();
        assertThat(PrivateLoginGuardAccessPolicy.isPublicRequest(MockServerHttpRequest.get("/apis/api.console.halo.run/v1alpha1/auth/login").build()))
            .isTrue();
        assertThat(PrivateLoginGuardAccessPolicy.isPublicRequest(MockServerHttpRequest.get("/api/v1alpha1/users/current").build()))
            .isTrue();
        assertThat(PrivateLoginGuardAccessPolicy.isPublicRequest(MockServerHttpRequest.get("/apis/plugin.halo.run/v1alpha1/plugins/global-private").build()))
            .isTrue();
        assertThat(PrivateLoginGuardAccessPolicy.isApiRequest(MockServerHttpRequest.get("/api/v1alpha1/users/current").build()))
            .isTrue();
        assertThat(PrivateLoginGuardAccessPolicy.isPublicRequest(MockServerHttpRequest.get("/posts/private").build()))
            .isFalse();
    }

    @Test
    void whitelistMatchingIsCaseInsensitive() {
        PrivateLoginGuardSettings settings = new PrivateLoginGuardSettings(true, true, List.of("admin", "Alice"));
        assertThat(settings.isUsernameAllowed("ADMIN")).isTrue();
        assertThat(settings.isUsernameAllowed("alice")).isTrue();
        assertThat(settings.isUsernameAllowed("bob")).isFalse();
    }

    @Test
    void anonymousPageRequestRedirectsToLogin() {
        PrivateLoginGuardWebFilter filter = new PrivateLoginGuardWebFilter(settingFetcher);
        PrivateLoginGuardSettings settings = new PrivateLoginGuardSettings(true, false, List.of());
        MockServerWebExchange exchange = MockServerWebExchange.from(
            MockServerHttpRequest.get("/posts/private?tag=halo").build()
        );

        when(settingFetcher.fetch(PrivateLoginGuardSettings.GROUP, PrivateLoginGuardSettings.class))
            .thenReturn(Mono.just(settings));

        StepVerifier.create(filter.filter(exchange, exchange1 -> exchange1.getResponse().setComplete()))
            .verifyComplete();

        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.FOUND);
        assertThat(exchange.getResponse().getHeaders().getLocation())
            .isEqualTo(java.net.URI.create("/login?redirect_uri=/posts/private?tag%3Dhalo"));
        ResponseCookie returnCookie = exchange.getResponse().getCookies().getFirst(PrivateLoginGuardWebFilter.RETURN_TO_COOKIE_NAME);
        assertThat(returnCookie).isNotNull();
        assertThat(decode(returnCookie.getValue())).isEqualTo("/posts/private?tag=halo");
    }

    @Test
    void loginLandingPageRestoresOriginalTarget() {
        PrivateLoginGuardWebFilter filter = new PrivateLoginGuardWebFilter(settingFetcher);
        PrivateLoginGuardSettings settings = new PrivateLoginGuardSettings(true, true, List.of("admin"));
        String encodedReturnTo = Base64.getUrlEncoder()
            .withoutPadding()
            .encodeToString("/posts/private?tag=halo".getBytes(StandardCharsets.UTF_8));
        MockServerWebExchange exchange = MockServerWebExchange.builder(
            MockServerHttpRequest.get("/uc")
                .cookie(new HttpCookie(PrivateLoginGuardWebFilter.RETURN_TO_COOKIE_NAME, encodedReturnTo))
                .build()
        )
            .principal(new UsernamePasswordAuthenticationToken(
                "admin",
                "n/a",
                AuthorityUtils.NO_AUTHORITIES
            ))
            .build();

        when(settingFetcher.fetch(PrivateLoginGuardSettings.GROUP, PrivateLoginGuardSettings.class))
            .thenReturn(Mono.just(settings));

        StepVerifier.create(filter.filter(exchange, current -> current.getResponse().setComplete()))
            .verifyComplete();

        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.FOUND);
        assertThat(exchange.getResponse().getHeaders().getLocation()).isEqualTo(URI.create("/posts/private?tag=halo"));
        ResponseCookie clearedCookie = exchange.getResponse().getCookies().getFirst(PrivateLoginGuardWebFilter.RETURN_TO_COOKIE_NAME);
        assertThat(clearedCookie).isNotNull();
        assertThat(clearedCookie.getMaxAge()).isZero();
    }

    @Test
    void authenticatedRequestOnOriginalTargetClearsReturnCookie() {
        PrivateLoginGuardWebFilter filter = new PrivateLoginGuardWebFilter(settingFetcher);
        PrivateLoginGuardSettings settings = new PrivateLoginGuardSettings(true, false, List.of());
        String encodedReturnTo = Base64.getUrlEncoder()
            .withoutPadding()
            .encodeToString("/posts/private?tag=halo".getBytes(StandardCharsets.UTF_8));
        MockServerWebExchange exchange = MockServerWebExchange.builder(
            MockServerHttpRequest.get("/posts/private?tag=halo")
                .cookie(new HttpCookie(PrivateLoginGuardWebFilter.RETURN_TO_COOKIE_NAME, encodedReturnTo))
                .build()
        )
            .principal(new UsernamePasswordAuthenticationToken(
                "admin",
                "n/a",
                AuthorityUtils.NO_AUTHORITIES
            ))
            .build();

        when(settingFetcher.fetch(PrivateLoginGuardSettings.GROUP, PrivateLoginGuardSettings.class))
            .thenReturn(Mono.just(settings));

        StepVerifier.create(filter.filter(exchange, current -> current.getResponse().setComplete()))
            .verifyComplete();

        assertThat(exchange.getResponse().getStatusCode()).isNull();
        ResponseCookie clearedCookie = exchange.getResponse().getCookies().getFirst(PrivateLoginGuardWebFilter.RETURN_TO_COOKIE_NAME);
        assertThat(clearedCookie).isNotNull();
        assertThat(clearedCookie.getMaxAge()).isZero();
    }

    private String decode(String value) {
        return new String(Base64.getUrlDecoder().decode(value), StandardCharsets.UTF_8);
    }

}
