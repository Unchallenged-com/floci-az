package io.floci.az.services.keyvault;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * What a Key Vault data-plane request needs from each permission model.
 *
 * <p>The access policy permission is the one each operation's REST reference names ("This operation requires the
 * secrets/get permission", Key Vault data-plane specifications 7.6 and 2026-04-01). Where Learn's "Configure
 * cryptographic key auto-rotation" names others, its {@code Get Rotation Policy}, {@code Set Rotation Policy} and
 * {@code Rotate} are used. A reference that names two ({@code certificates/manageissuers/getissuers}) accepts either.
 *
 * <p>The data action is the one Learn's "Azure permissions for Security" describes for the operation
 * ({@code Microsoft.KeyVault/vaults/secrets/getSecret/action}: "Gets the value of a secret"), and recorded refusals
 * confirm for {@code getSecret}, {@code readMetadata} (List Secrets), {@code setSecret}, {@code keys/create} and
 * {@code certificates/read}. Learn names no data action for the deleted-object reads, Get Key Attestation or the
 * certificate contacts' reads: they take the action of the same read on a live object ({@code readMetadata},
 * {@code keys/read}, {@code certificates/read}) and {@code certificatecontacts/write}, which "Manage Certificate
 * Contact" describes.
 *
 * @param kind              {@code secrets}, {@code keys} or {@code certificates}: the access policy permission kind and
 *                          the path segment of the object's scope
 * @param item              the object's name, whose scope a role may be assigned at; null for a vault-wide operation
 * @param dataAction        the Azure RBAC data action
 * @param policyPermissions the access policy permissions, any of which allows the operation
 */
record KeyVaultOperation(String kind, String item, String dataAction, List<String> policyPermissions) {

    private static final String VAULTS = "Microsoft.KeyVault/vaults/";
    private static final Map<String, String> CRYPTO_ACTIONS = Map.of("encrypt", "encrypt", "decrypt", "decrypt",
            "sign", "sign", "verify", "verify", "wrapkey", "wrap", "unwrapkey", "unwrap", "release", "release");
    private static final Map<String, String> CRYPTO_PERMISSIONS = Map.of("encrypt", "encrypt", "decrypt", "decrypt",
            "sign", "sign", "verify", "verify", "wrapkey", "wrapKey", "unwrapkey", "unwrapKey", "release", "release");

    /** The operation a request names, or empty for a path no permission covers (the vault's root, {@code rng}). */
    static Optional<KeyVaultOperation> of(String method, String path) {
        String trimmed = path == null ? "" : path.split("\\?", 2)[0];
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        if (trimmed.isEmpty()) {
            return Optional.empty();
        }
        String[] parts = trimmed.split("/");
        String verb = method.toUpperCase(Locale.ROOT);
        return Optional.ofNullable(switch (parts[0].toLowerCase(Locale.ROOT)) {
            case "secrets" -> secret(verb, parts);
            case "deletedsecrets" -> deleted("secrets", "secrets/readMetadata/action", verb, parts);
            case "keys" -> key(verb, parts);
            case "deletedkeys" -> deleted("keys", "keys/read", verb, parts);
            case "certificates" -> certificate(verb, parts);
            case "deletedcertificates" -> deleted("certificates", "certificates/read", verb, parts);
            default -> null;
        });
    }

    private static KeyVaultOperation op(String kind, String item, String action, String... permissions) {
        return new KeyVaultOperation(kind, item, VAULTS + action, List.of(permissions));
    }

    private static KeyVaultOperation secret(String verb, String[] parts) {
        if (parts.length == 1) {
            return op("secrets", null, "secrets/readMetadata/action", "list");
        }
        String name = parts[1];
        if (parts.length == 2 && "restore".equals(name) && "POST".equals(verb)) {
            return op("secrets", null, "secrets/restore/action", "restore");
        }
        String rest = parts.length > 2 ? parts[2] : "";
        if ("backup".equals(rest)) {
            return op("secrets", name, "secrets/backup/action", "backup");
        }
        if ("versions".equals(rest) && parts.length == 3) {
            return op("secrets", name, "secrets/readMetadata/action", "list");
        }
        if (parts.length == 2) {
            return switch (verb) {
                case "PUT" -> op("secrets", name, "secrets/setSecret/action", "set");
                case "DELETE" -> op("secrets", name, "secrets/delete", "delete");
                case "PATCH" -> op("secrets", name, "secrets/update/action", "set");
                default -> op("secrets", name, "secrets/getSecret/action", "get");
            };
        }
        return "PATCH".equals(verb) ? op("secrets", name, "secrets/update/action", "set")
                : op("secrets", name, "secrets/getSecret/action", "get");
    }

    private static KeyVaultOperation key(String verb, String[] parts) {
        if (parts.length == 1) {
            return op("keys", null, "keys/read", "list");
        }
        String name = parts[1];
        if (parts.length == 2 && "restore".equals(name) && "POST".equals(verb)) {
            return op("keys", null, "keys/restore/action", "restore");
        }
        String rest = parts.length > 2 ? parts[2].toLowerCase(Locale.ROOT) : "";
        String last = parts[parts.length - 1].toLowerCase(Locale.ROOT);
        if (parts.length > 2 && "POST".equals(verb) && CRYPTO_ACTIONS.containsKey(last)) {
            return op("keys", name, "keys/" + CRYPTO_ACTIONS.get(last) + "/action", CRYPTO_PERMISSIONS.get(last));
        }
        return switch (rest) {
            case "backup" -> op("keys", name, "keys/backup/action", "backup");
            case "create" -> op("keys", name, "keys/create/action", "create");
            case "rotate" -> op("keys", name, "keys/rotate/action", "rotate");
            case "rotationpolicy" -> "PUT".equals(verb)
                    ? op("keys", name, "keyrotationpolicies/write", "setrotationpolicy")
                    : op("keys", name, "keyrotationpolicies/read", "getrotationpolicy");
            case "versions" -> parts.length == 3 ? op("keys", name, "keys/read", "list") : keyItem(verb, name);
            default -> keyItem(verb, name);
        };
    }

    private static KeyVaultOperation keyItem(String verb, String name) {
        return switch (verb) {
            case "PUT" -> op("keys", name, "keys/import/action", "import");
            case "DELETE" -> op("keys", name, "keys/delete", "delete");
            case "PATCH" -> op("keys", name, "keys/update/action", "update");
            default -> op("keys", name, "keys/read", "get");
        };
    }

    private static KeyVaultOperation certificate(String verb, String[] parts) {
        if (parts.length == 1) {
            return op("certificates", null, "certificates/read", "list");
        }
        String name = parts[1];
        if ("contacts".equals(name) && parts.length == 2) {
            return op("certificates", null, "certificatecontacts/write", "managecontacts");
        }
        if ("issuers".equals(name)) {
            return switch (verb) {
                case "PUT", "PATCH" -> op("certificates", null, "certificatecas/write", "setissuers");
                case "DELETE" -> op("certificates", null, "certificatecas/delete", "manageissuers", "deleteissuers");
                default -> op("certificates", null, "certificatecas/read", "manageissuers", "getissuers");
            };
        }
        if (parts.length == 2 && "restore".equals(name) && "POST".equals(verb)) {
            return op("certificates", null, "certificates/restore/action", "restore");
        }
        String rest = parts.length > 2 ? parts[2] : "";
        return switch (rest) {
            case "create" -> op("certificates", name, "certificates/create/action", "create");
            case "import" -> op("certificates", name, "certificates/import/action", "import");
            case "backup" -> op("certificates", name, "certificates/backup/action", "backup");
            case "versions" -> parts.length == 3 ? op("certificates", name, "certificates/read", "list")
                    : certificateItem(verb, name);
            case "pending" -> parts.length > 3 ? op("certificates", name, "certificates/create/action", "create")
                    : "GET".equals(verb) ? op("certificates", name, "certificates/read", "get")
                    : op("certificates", name, "certificates/update/action", "update");
            default -> certificateItem(verb, name);
        };
    }

    private static KeyVaultOperation certificateItem(String verb, String name) {
        return switch (verb) {
            case "DELETE" -> op("certificates", name, "certificates/delete", "delete");
            case "PATCH" -> op("certificates", name, "certificates/update/action", "update");
            default -> op("certificates", name, "certificates/read", "get");
        };
    }

    /** A deleted object's list, read, purge or recovery; {@code readAction} is the live object's read action. */
    private static KeyVaultOperation deleted(String kind, String readAction, String verb, String[] parts) {
        if (parts.length == 1) {
            return "certificates".equals(kind) ? op(kind, null, readAction, "get", "list")
                    : op(kind, null, readAction, "list");
        }
        String name = parts[1];
        if (parts.length > 2 && "recover".equals(parts[2])) {
            return op(kind, name, kind + "/recover/action", "recover");
        }
        return "DELETE".equals(verb) ? op(kind, name, kind + "/purge/action", "purge")
                : op(kind, name, readAction, "get");
    }
}
