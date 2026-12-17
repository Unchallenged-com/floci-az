package io.floci.az.services.keyvault;

import io.floci.az.config.EmulatorConfig;
import io.floci.az.core.AzureRequest;
import io.floci.az.core.arm.ArmJson;
import io.floci.az.core.auth.BearerClaims;
import io.floci.az.services.authorization.RoleAssignmentEvaluator;
import io.floci.az.services.authorization.RoleAssignmentEvaluator.DataGrant;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * {@code parity-overrides.strict-data-roles} for the Key Vault data plane, after {@code strict-tokens} verified the
 * token: the caller must be allowed the operation by the vault's permission model, as the vault's
 * {@code enableRbacAuthorization} chooses it. "When true, the key vault will use Role Based Access Control (RBAC) for
 * authorization of data actions, and the access policies specified in vault properties will be ignored. When false,
 * the key vault will use the access policies" (the {@code Microsoft.KeyVault} 2026-05-15 specification); "vaults where
 * enableRbacAuthorization is null (from older API versions) continue using access policies" (Learn's "Plan for Azure
 * RBAC as the default access control model in Key Vault"). A vault created from API version 2026-02-01 without the
 * setting holds {@code true} ({@link KeyVaultArmService}).
 *
 * <ul>
 *   <li>Azure RBAC: the caller's role assignments, and its groups', at the secret, key or certificate, the vault or a
 *   scope above it ({@link RoleAssignmentEvaluator#allowsDataAction}), against the operation's data action
 *   ({@link KeyVaultOperation}). The refusal is the {@code 403 Forbidden} with inner code {@code ForbiddenByRbac}
 *   Azure SDK error reports of 2024 and 2025 show whole.</li>
 *   <li>Access policies: the vault's entries of the token's tenant whose {@code objectId} is the caller or a group it
 *   belongs to, an entry with an {@code applicationId} only for a token of that application ("Application ID of the
 *   client making request on behalf of a principal"), against the permission each operation's REST reference
 *   requires; {@code all} grants every permission of its kind. The refusal is the {@code 403 Forbidden} with inner
 *   code {@code AccessDenied} that error reports of 2024 to 2026 show.</li>
 * </ul>
 *
 * <p>A Managed HSM is not checked: its local RBAC is its own role system.
 */
@ApplicationScoped
public class KeyVaultDataAccess {

    private static final Logger LOG = Logger.getLogger(KeyVaultDataAccess.class);
    private static final String HELP_LINK = "https://go.microsoft.com/fwlink/?linkid=2125287";

    private final EmulatorConfig config;
    private final KeyVaultArmService vaults;
    private final RoleAssignmentEvaluator roles;

    @Inject
    public KeyVaultDataAccess(EmulatorConfig config, KeyVaultArmService vaults, RoleAssignmentEvaluator roles) {
        this.config = config;
        this.vaults = vaults;
        this.roles = roles;
    }

    /**
     * The refusal for a vault request whose token {@link KeyVaultTokenGate} accepted, or empty when it may be served.
     *
     * @param path the request's path after the vault, without its query
     */
    public Optional<Response> refusal(AzureRequest request, String account, String path) {
        if (!config.strictTokens() || !config.strictDataRoles()) {
            return Optional.empty();
        }
        Optional<KeyVaultOperation> operation = KeyVaultOperation.of(request.method(), path);
        if (operation.isEmpty()) {
            return Optional.empty();
        }
        String authorization = request.headers().getHeaderString("Authorization");
        BearerClaims token = BearerClaims.parse(authorization);
        String tenant = token.claims().getOrDefault("tid", "");
        Optional<Map<String, Object>> vault = vaults.dataPlaneVault(account);
        Map<String, Object> properties = vault.map(document -> ArmJson.cast(document.get("properties")))
                .orElse(Map.of());
        String vaultName = vault.map(document -> String.valueOf(document.get("name"))).orElse(account);
        String location = vault.map(document -> String.valueOf(document.get("location"))).orElse("");
        String caller = "appid=" + token.appId() + ";oid=" + token.oid() + ";iss=" + token.claims().get("iss");
        KeyVaultOperation op = operation.get();
        if (Boolean.TRUE.equals(properties.get("enableRbacAuthorization")) || vault.isEmpty()) {
            String vaultId = vault.map(document -> String.valueOf(document.get("id")))
                    .orElse("/providers/Microsoft.KeyVault/vaults/" + account);
            String scope = op.item() == null ? vaultId : vaultId + "/" + op.kind() + "/" + op.item();
            if (vault.isPresent() && roles.allowsDataAction(tenant, token.oid(), scope, op.dataAction())) {
                return Optional.empty();
            }
            return refuse(request, op.dataAction(), forbidden(rbacMessage(caller, op.dataAction(), scope, vaultName,
                    location), "ForbiddenByRbac"));
        }
        List<DataGrant> grants = policyGrants(properties, tenant, token.appId(), op.kind());
        for (String permission : op.policyPermissions()) {
            if (roles.anyGrantAllows(tenant, token.oid(), grants, permission)) {
                return Optional.empty();
            }
        }
        String permission = op.kind() + " " + op.policyPermissions().getFirst();
        return refuse(request, permission, forbidden("The user, group or application '" + caller + "' does not have "
                + permission + " permission on key vault '" + vaultName + ";location=" + location
                + "'. For help resolving this issue, please see " + HELP_LINK, "AccessDenied"));
    }

    /**
     * The access policy entries that apply to a token of {@code tenant} and {@code appId}, as grants of their
     * {@code kind} permissions; {@code all} is every permission.
     */
    private static List<DataGrant> policyGrants(Map<String, Object> properties, String tenant, String appId,
                                                String kind) {
        List<DataGrant> grants = new ArrayList<>();
        if (!(properties.get("accessPolicies") instanceof List<?> entries)) {
            return grants;
        }
        for (Object entry : entries) {
            if (!(entry instanceof Map<?, ?> map)) {
                continue;
            }
            Map<String, Object> policy = ArmJson.cast(map);
            String application = ArmJson.string(policy, "applicationId", "");
            boolean ofApplication = application.isBlank() || application.equalsIgnoreCase(appId);
            if (!tenant.equalsIgnoreCase(ArmJson.string(policy, "tenantId", "")) || !ofApplication
                    || !(policy.get("objectId") instanceof String objectId)) {
                continue;
            }
            List<String> granted = new ArrayList<>();
            if (policy.get("permissions") instanceof Map<?, ?> permissions
                    && permissions.get(kind) instanceof List<?> names) {
                names.forEach(name -> granted.add("all".equalsIgnoreCase(String.valueOf(name)) ? "*"
                        : String.valueOf(name)));
            }
            grants.add(new DataGrant(objectId, granted, List.of()));
        }
        return grants;
    }

    /**
     * The recorded message: the resource in lowercase, the vault by the name it was created with, and
     * {@code DecisionReason: null} followed by a space, as Azure writes it.
     */
    private static String rbacMessage(String caller, String action, String scope, String vaultName, String location) {
        return "Caller is not authorized to perform action on resource.\r\n"
                + "If role assignments, deny assignments or role definitions were changed recently, please observe"
                + " propagation time.\r\n"
                + "Caller: " + caller + "\r\n"
                + "Action: '" + action + "'\r\n"
                + "Resource: '" + scope.toLowerCase(Locale.ROOT) + "'\r\n"
                + "Assignment: (not found)\r\n"
                + "DenyAssignmentId: null\r\n"
                + "DecisionReason: null \r\n"
                + "Vault: " + vaultName + ";location=" + location + "\r\n";
    }

    private static Response forbidden(String message, String innerCode) {
        return Response.status(403).type(MediaType.APPLICATION_JSON)
                .entity(Map.of("error", Map.of("code", "Forbidden", "message", message,
                        "innererror", Map.of("code", innerCode))))
                .build();
    }

    private static Optional<Response> refuse(AzureRequest request, String what, Response response) {
        // The body reads as Azure's; the log is where the emulator says which switch refused it.
        LOG.infov("Refused {0} /{1}: the caller is not allowed {2}"
                + " (floci-az.parity-overrides.strict-data-roles is on)", request.method(), request.resourcePath(), what);
        return Optional.of(response);
    }
}
