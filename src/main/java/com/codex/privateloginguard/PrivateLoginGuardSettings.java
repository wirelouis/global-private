package com.codex.privateloginguard;

import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

public record PrivateLoginGuardSettings(
    boolean enabled,
    boolean whitelistEnabled,
    List<String> allowedUsernames
) {

    public static final String GROUP = "basic";

    public static PrivateLoginGuardSettings defaults() {
        return new PrivateLoginGuardSettings(true, false, List.of("admin"));
    }

    public PrivateLoginGuardSettings {
        allowedUsernames = allowedUsernames == null ? List.of() : List.copyOf(allowedUsernames);
    }

    public Set<String> normalizedAllowedUsernames() {
        return allowedUsernames.stream()
            .filter(name -> name != null && !name.isBlank())
            .map(String::trim)
            .map(String::toLowerCase)
            .collect(Collectors.toUnmodifiableSet());
    }

    public boolean isUsernameAllowed(String username) {
        if (!whitelistEnabled) {
            return true;
        }
        if (username == null || username.isBlank()) {
            return false;
        }
        return normalizedAllowedUsernames().contains(username.trim().toLowerCase());
    }
}
