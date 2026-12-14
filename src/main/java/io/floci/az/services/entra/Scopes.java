package io.floci.az.services.entra;

import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Set;

/** Reads the audience and the {@code scp} claim out of a {@code scope} (or v1 {@code resource}) value. */
final class Scopes {

    /** OIDC scopes that ask for an id token or a refresh token, never for resource access. */
    private static final Set<String> OIDC_RESERVED = Set.of("openid", "profile", "email", "offline_access");

    private Scopes() {
    }

    static Set<String> values(String scope) {
        return scope == null || scope.isBlank() ? Set.of()
                : new LinkedHashSet<>(Arrays.asList(scope.trim().split("\\s+")));
    }

    /**
     * v2.0 client_credentials scope is {@code {resource}/.default}; the audience is the resource. MSAL sends
     * {@code openid profile offline_access} with it, in no set order: those name no resource.
     */
    static String clientCredentialsAudience(String scope, String baseUrl) {
        String first = values(scope).stream().filter(value -> !OIDC_RESERVED.contains(value)).findFirst()
                .orElse(firstScope(scope, baseUrl));
        if (first.endsWith("/.default")) {
            return first.substring(0, first.length() - "/.default".length());
        }
        return first;
    }

    /**
     * The resource a v2.0 delegated request is for: its first scope that is not an OIDC one, without the permission
     * after its last slash ({@code https://management.core.windows.net//.default} is for
     * {@code https://management.core.windows.net/}). Learn's scopes reference: "if the resource identifier is omitted
     * in the scope parameter, the resource is assumed to be Microsoft Graph", so a bare permission, or OIDC scopes
     * alone, are for {@code graph}.
     */
    static String resource(String scope, String graph) {
        for (String value : values(scope)) {
            if (OIDC_RESERVED.contains(value)) {
                continue;
            }
            int slash = value.lastIndexOf('/');
            int scheme = value.indexOf("://");
            if (slash < 0) {
                return graph;
            }
            return scheme >= 0 && slash <= scheme + 2 ? value : value.substring(0, slash);
        }
        return graph;
    }

    /** Delegated access tokens retain OIDC consent so UserInfo can enforce it. */
    static String delegatedScopes(String scope) {
        if (scope == null || scope.isBlank()) {
            return null;
        }
        return String.join(" ", Arrays.stream(scope.trim().split("\\s+"))
                .filter(value -> !"offline_access".equals(value)).toList());
    }

    /** The first requested scope, or the base URL when none was sent. */
    static String firstScope(String scope, String baseUrl) {
        if (scope == null || scope.isBlank()) {
            return baseUrl;
        }
        return scope.split("\\s+")[0];
    }

    /** The {@code scp} claim: the requested scopes minus the OIDC reserved ones, or null when none remain. */
    static String normalize(String scope) {
        if (scope == null || scope.isBlank()) {
            return null;
        }
        StringBuilder sb = new StringBuilder();
        for (String s : scope.split("\\s+")) {
            if (OIDC_RESERVED.contains(s)) {
                continue;
            }
            if (sb.length() > 0) {
                sb.append(' ');
            }
            sb.append(s);
        }
        return sb.length() == 0 ? null : sb.toString();
    }
}
