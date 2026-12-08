package com.codex.privateloginguard;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import java.net.URI;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;
import run.halo.app.plugin.PluginContext;
import run.halo.app.plugin.ReactiveSettingFetcher;

@ExtendWith(MockitoExtension.class)
class PrivateLoginGuardPluginTest {
    @Mock PluginContext context;
    @Mock ReactiveSettingFetcher settingFetcher;
    @InjectMocks PrivateLoginGuardPlugin plugin;
    private static final JsonNodeFactory JSON = JsonNodeFactory.instance;

    @Test
    void pluginLifecycleIsSafe() {
        plugin.start();
        plugin.stop();
    }

    @Test
    void onlyNativeAuthAndHealthRoutesAreExempt() {
        for (String path : List.of("/login", "/logout", "/signup", "/system/setup",
            "/challenges/two-factor/totp", "/password-reset/email", "/password-reset/email/token",
            "/login/social/github", "/oauth2/authorization/github", "/login/oauth2/code/github",
            "/actuator/health/readiness")) {
            assertThat(PrivateLoginGuardAccessPolicy.isPublicRequest(MockServerHttpRequest.get(path).build()))
                .as(path).isTrue();
        }
        for (String path : List.of("/", "/posts/private", "/archives", "/rss.xml", "/sitemap.xml",
            "/upload/photo.png", "/upload/private.mp4", "/upload/file.pdf", "/apis/api.content.halo.run/v1alpha1/posts",
            "/api/v1alpha1/posts", "/apis/plugin.halo.run/v1alpha1/plugins/global-private",
            "/console", "/uc", "/themes/default/secret", "/login/unrelated", "/actuator/env")) {
            assertThat(PrivateLoginGuardAccessPolicy.isPublicRequest(MockServerHttpRequest.get(path).build()))
                .as(path).isFalse();
        }
        assertThat(PrivateLoginGuardAccessPolicy.isPublicRequest(MockServerHttpRequest.options("/api/posts").build())).isFalse();
    }

    @Test
    void partialSettingsAreDefaultOnAndExplicitOffIsRespected() {
        assertThat(PrivateLoginGuardSettings.fromJson(JSON.objectNode()).enabled()).isTrue();
        assertThat(PrivateLoginGuardSettings.fromJson(JSON.objectNode().put("whitelistEnabled", true)).enabled()).isTrue();
        assertThat(PrivateLoginGuardSettings.fromJson(JSON.objectNode().put("enabled", false)).enabled()).isFalse();
        var config = JSON.objectNode().put("whitelistEnabled", true);
        config.putArray("allowedUsernames").add("Alice");
        var settings = PrivateLoginGuardSettings.fromJson(config);
        assertThat(settings.isUsernameAllowed("alice")).isTrue();
        assertThat(settings.isUsernameAllowed("bob")).isFalse();
    }

    @Test
    void anonymousPageRedirectsToNativeLoginWithQueryAndNoCookie() {
        when(settingFetcher.get("basic")).thenReturn(Mono.just(JSON.objectNode()));
        var exchange = MockServerWebExchange.from(MockServerHttpRequest.get("/posts/private?tag=halo&sort=asc")
            .accept(MediaType.TEXT_HTML).build());
        var reached = new AtomicBoolean();
        verify(exchange, reached, null);
        assertThat(reached.get()).isFalse();
        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.FOUND);
        assertThat(exchange.getResponse().getHeaders().getLocation())
            .isEqualTo(URI.create("/login?redirect_uri=%2Fposts%2Fprivate%3Ftag%3Dhalo%26sort%3Dasc"));
        assertThat(exchange.getResponse().getHeaders().getFirst(HttpHeaders.CACHE_CONTROL)).isEqualTo("private, no-store");
        assertThat(exchange.getResponse().getCookies()).isEmpty();
    }

    @Test
    void anonymousContentApiMediaAndFeedAreDenied() {
        when(settingFetcher.get("basic")).thenReturn(Mono.empty());
        for (String path : List.of("/apis/api.content.halo.run/v1alpha1/posts", "/upload/private.png",
            "/upload/private.mp4", "/upload/report.pdf", "/rss.xml")) {
            var exchange = MockServerWebExchange.from(MockServerHttpRequest.get(path).build());
            var reached = new AtomicBoolean();
            verify(exchange, reached, null);
            assertThat(reached.get()).as(path).isFalse();
            assertThat(exchange.getResponse().getStatusCode()).as(path).isEqualTo(HttpStatus.UNAUTHORIZED);
        }
    }

    @Test
    void nativeAuthRoutesDoNotReadSettingsOrBlockRejectedUser() {
        var exchange = MockServerWebExchange.from(MockServerHttpRequest.get("/login").build());
        var reached = new AtomicBoolean();
        verify(exchange, reached, null);
        assertThat(reached.get()).isTrue();
    }

    @Test
    void anonymousAndIncompleteAuthenticationCannotReadContent() {
        when(settingFetcher.get("basic")).thenReturn(Mono.just(JSON.objectNode()));
        for (Authentication auth : List.of(
            new AnonymousAuthenticationToken("key", "guest", AuthorityUtils.createAuthorityList("ROLE_anonymous")),
            new UsernamePasswordAuthenticationToken("alice", "password"))) {
            var exchange = MockServerWebExchange.from(MockServerHttpRequest.get("/").build());
            var reached = new AtomicBoolean();
            verify(exchange, reached, auth);
            assertThat(reached.get()).isFalse();
            assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.FOUND);
        }
    }

    @Test
    void whitelistAllowsNamedUsersAndSuperAdminButRejectsOthers() {
        var config = JSON.objectNode().put("enabled", true).put("whitelistEnabled", true);
        config.putArray("allowedUsernames").add("alice");
        when(settingFetcher.get("basic")).thenReturn(Mono.just(config));
        for (String username : List.of("alice", "bob", "owner")) {
            var exchange = MockServerWebExchange.from(MockServerHttpRequest.get("/posts/private").build());
            var reached = new AtomicBoolean();
            var auth = new UsernamePasswordAuthenticationToken(username, "n/a",
                AuthorityUtils.createAuthorityList("ROLE_anonymous", "ROLE_authenticated",
                    username.equals("owner") ? "ROLE_super-role" : "ROLE_test"));
            verify(exchange, reached, auth);
            assertThat(reached.get()).isEqualTo(!username.equals("bob"));
            if (username.equals("bob")) {
                assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
            }
        }
    }

    @Test
    void haloNativeAuthenticatedUsersCanOpenHomeAndUserCenter() {
        when(settingFetcher.get("basic")).thenReturn(Mono.just(JSON.objectNode()));
        var auth = new UsernamePasswordAuthenticationToken("alice", "n/a",
            AuthorityUtils.createAuthorityList("ROLE_authenticated", "ROLE_anonymous"));
        for (String path : List.of("/", "/uc", "/console", "/posts/private",
            "/apis/api.content.halo.run/v1alpha1/posts", "/upload/photo.png")) {
            var exchange = MockServerWebExchange.from(MockServerHttpRequest.get(path).build());
            var reached = new AtomicBoolean();
            verify(exchange, reached, auth);
            assertThat(reached.get()).as(path).isTrue();
            assertThat(exchange.getResponse().getHeaders().getLocation()).isNull();
        }
    }

    @Test
    void haloAnonymousPrincipalStillCannotReadContent() {
        when(settingFetcher.get("basic")).thenReturn(Mono.just(JSON.objectNode()));
        var auth = new UsernamePasswordAuthenticationToken("anonymousUser", "n/a",
            AuthorityUtils.createAuthorityList("ROLE_anonymous"));
        var exchange = MockServerWebExchange.from(MockServerHttpRequest.get("/").build());
        var reached = new AtomicBoolean();
        verify(exchange, reached, auth);
        assertThat(reached.get()).isFalse();
        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.FOUND);
    }

    @Test
    void disabledPluginDoesNotIntercept() {
        when(settingFetcher.get("basic")).thenReturn(Mono.just(JSON.objectNode().put("enabled", false)));
        var exchange = MockServerWebExchange.from(MockServerHttpRequest.get("/").build());
        var reached = new AtomicBoolean();
        verify(exchange, reached, null);
        assertThat(reached.get()).isTrue();
    }

    @Test
    void unsafeReturnTargetsAreReplacedByHome() {
        for (String target : List.of("https://halo.test//evil.test", "https://halo.test/%2Fevil.test",
            "https://halo.test/%5Cevil.test", "https://halo.test/%0Aevil.test")) {
            assertThat(PrivateLoginGuardAccessPolicy.safeReturnTarget(URI.create(target))).isEqualTo("/");
        }
        assertThat(PrivateLoginGuardAccessPolicy.safeReturnTarget(URI.create("https://halo.test/archives?page=2")))
            .isEqualTo("/archives?page=2");
    }

    private void verify(MockServerWebExchange exchange, AtomicBoolean reached, Authentication auth) {
        var operation = new PrivateLoginGuardWebFilter(settingFetcher).filter(exchange, current -> {
            reached.set(true);
            return current.getResponse().setComplete();
        });
        if (auth != null) {
            operation = operation.contextWrite(ReactiveSecurityContextHolder.withAuthentication(auth));
        }
        StepVerifier.create(operation).verifyComplete();
    }
}
