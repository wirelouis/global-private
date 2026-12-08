package com.codex.privateloginguard;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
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

    // ConfigMap entries may be missing or partial after installation/upgrade.
    // Preserve default-on semantics rather than allowing primitive booleans to become false.
    static PrivateLoginGuardSettings fromJson(JsonNode node) {
        var defaults = defaults();
        boolean enabled = !node.path("enabled").isBoolean() || node.path("enabled").booleanValue();
        var whitelistNode = node.path("whitelistEnabled");
        boolean whitelist = whitelistNode.isMissingNode() ? defaults.whitelistEnabled()
            : !whitelistNode.isBoolean() || whitelistNode.booleanValue();
        var names = node.path("allowedUsernames");
        List<String> users = new ArrayList<>();
        if (names.isMissingNode()) {
            users.addAll(defaults.allowedUsernames());
        } else if (names.isArray()) {
            for (JsonNode name : names) {
                if (name.isTextual() && !name.asText().isBlank()) {
                    users.add(name.asText());
                }
            }
        }
        return new PrivateLoginGuardSettings(enabled, whitelist, users);
    }

    public PrivateLoginGuardSettings {
        allowedUsernames = allowedUsernames == null ? List.of() : List.copyOf(allowedUsernames);
    }

    public Set<String> normalizedAllowedUsernames() {
        return allowedUsernames.stream()
            .filter(name -> !name.isBlank())
            .map(name -> name.trim().toLowerCase(Locale.ROOT))
            .collect(Collectors.toUnmodifiableSet());
    }

    public boolean isUsernameAllowed(String username) {
        return !whitelistEnabled || (username != null && !username.isBlank()
            && normalizedAllowedUsernames().contains(username.trim().toLowerCase(Locale.ROOT)));
    }
}
