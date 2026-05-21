package com.codex.privateloginguard;

import org.springframework.http.server.reactive.ServerHttpRequest;

final class PrivateLoginGuardRequestRules {

    private PrivateLoginGuardRequestRules() {
    }

    static boolean isPublicRequest(ServerHttpRequest request) {
        return PrivateLoginGuardAccessPolicy.isPublicRequest(request);
    }
}
