package io.floci.az.compat;

import com.azure.core.credential.AccessToken;
import com.azure.core.credential.TokenCredential;
import com.azure.core.exception.HttpResponseException;
import com.azure.security.keyvault.secrets.SecretClient;
import com.azure.security.keyvault.secrets.SecretClientBuilder;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import reactor.core.publisher.Mono;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.nio.charset.StandardCharsets;
import java.time.OffsetDateTime;
import java.util.Base64;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * The Key Vault Secrets SDK, with an Entra credential, against an emulator started with
 * {@code parity-overrides.strict-tokens} and {@code strict-data-roles}: an RBAC vault answers by the caller's roles,
 * a vault without RBAC authorization by its access policies, and a refusal is {@code 403}. Skipped when a token whose
 * principal holds no role reads a vault (the switches are off).
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@DisplayName("Key Vault: the Secrets SDK under strict-data-roles")
class KeyVaultDataRolesCompatibilityTest {

    private static final String SUBSCRIPTION = "00000000-0000-0000-0000-000000000001";
    private static final String SECRETS_OFFICER = "b86a8fe4-44ce-4948-aee5-eccb2c155cd7";
    private static final String SECRETS_USER = "4633458b-17de-408a-b874-0445c86b69e6";
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final HttpClient HTTP = HttpClient.newHttpClient();

    private final String group = EmulatorConfig.httpBase() + "/subscriptions/" + SUBSCRIPTION
            + "/resourceGroups/kv-roles-sdk-rg";
    private String armBearer;
    private String principal;

    @BeforeAll
    void setup() throws Exception {
        EmulatorConfig.assumeEmulatorRunning();
        armBearer = "Bearer " + token(EntraTokens.ARM_SCOPE);
        send(HttpRequest.newBuilder(URI.create(group + "?api-version=2021-04-01")).header("Authorization", armBearer)
                .header("Content-Type", "application/json")
                .PUT(HttpRequest.BodyPublishers.ofString("{\"location\":\"eastus\"}")));
        String token = token("https://vault.azure.net/.default");
        principal = JSON.readTree(Base64.getUrlDecoder().decode(token.split("\\.")[1])).get("oid").asText();

        String probe = createVault(true, "[]");
        int status = HTTP.send(HttpRequest.newBuilder(URI.create(dataPlane(probe) + "/secrets?api-version=7.6"))
                .header("Authorization", "Bearer " + token).GET().build(), BodyHandlers.discarding()).statusCode();
        assumeTrue(status == 403, "strict-data-roles is off: a token with no role answered " + status);
    }

    /** A client-credentials token of the dev app for {@code scope} alone. */
    private static String token(String scope) throws Exception {
        return JSON.readTree(send(HttpRequest.newBuilder(URI.create(EmulatorConfig.httpBase() + "/"
                        + EntraTokens.TENANT + "/oauth2/v2.0/token"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString("grant_type=client_credentials&client_id="
                        + EntraTokens.CLIENT_ID + "&client_secret=" + EntraTokens.CLIENT_SECRET + "&scope="
                        + URLEncoder.encode(scope, StandardCharsets.UTF_8))))).get("access_token").asText();
    }

    /** The SDK's credential: a token for the scope the vault's challenge names, requested alone. */
    private static TokenCredential credential() {
        return context -> Mono.fromCallable(() -> new AccessToken(token(context.getScopes().get(0)),
                OffsetDateTime.now().plusMinutes(30)));
    }

    private static String send(HttpRequest.Builder request) throws Exception {
        HttpResponse<String> response = HTTP.send(request.build(), BodyHandlers.ofString(StandardCharsets.UTF_8));
        assertTrue(response.statusCode() < 300, response.statusCode() + " " + response.body());
        return response.body();
    }

    private String vaultId(String vault) {
        return group + "/providers/Microsoft.KeyVault/vaults/" + vault;
    }

    /**
     * A new vault of the default tenant, created with API version 2026-02-01; answers its name. {@code rbac} null
     * leaves {@code enableRbacAuthorization} out of the request.
     */
    private String createVault(Boolean rbac, String accessPolicies) throws Exception {
        String vault = "kvsdk" + UUID.randomUUID().toString().replace("-", "").substring(0, 12);
        String setting = rbac == null ? "" : "\"enableRbacAuthorization\":" + rbac + ",";
        send(HttpRequest.newBuilder(URI.create(vaultId(vault) + "?api-version=2026-02-01"))
                .header("Authorization", armBearer).header("Content-Type", "application/json")
                .PUT(HttpRequest.BodyPublishers.ofString("{\"location\":\"eastus\",\"properties\":{\"tenantId\":\""
                        + EntraTokens.TENANT + "\"," + setting
                        + "\"sku\":{\"family\":\"A\",\"name\":\"standard\"},\"accessPolicies\":" + accessPolicies
                        + "}}")));
        return vault;
    }

    private void assign(String vault, String role) throws Exception {
        String body = "{\"properties\":{\"roleDefinitionId\":\"/subscriptions/" + SUBSCRIPTION
                + "/providers/Microsoft.Authorization/roleDefinitions/" + role + "\",\"principalId\":\"" + principal
                + "\"}}";
        send(HttpRequest.newBuilder(URI.create(vaultId(vault) + "/providers/Microsoft.Authorization/roleAssignments/"
                        + UUID.randomUUID() + "?api-version=2022-04-01"))
                .header("Authorization", armBearer).header("Content-Type", "application/json")
                .PUT(HttpRequest.BodyPublishers.ofString(body)));
    }

    private static String dataPlane(String vault) {
        return EmulatorConfig.httpBase() + "/" + vault + "-keyvault";
    }

    private static SecretClient client(String vault) {
        return new SecretClientBuilder().vaultUrl(dataPlane(vault).replaceFirst("^http://", "https://"))
                .credential(credential()).addPolicy(new EmulatorConfig.ForceHttpPolicy())
                .disableChallengeResourceVerification().buildClient();
    }

    private static HttpResponseException refusal(Runnable call) {
        return assertThrows(HttpResponseException.class, call::run);
    }

    @Test
    @DisplayName("an RBAC vault refuses a caller without a role with ForbiddenByRbac")
    void anRbacVaultRefusesACallerWithoutARole() throws Exception {
        SecretClient client = client(createVault(true, "[]"));
        HttpResponseException refused = refusal(() -> client.getSecret("db-password"));
        assertEquals(403, refused.getResponse().getStatusCode());
        assertTrue(refused.getMessage().contains("Caller is not authorized to perform action on resource."),
                refused.getMessage());
        assertEquals(403, refusal(() -> client.setSecret("db-password", "v")).getResponse().getStatusCode());
    }

    @Test
    @DisplayName("Key Vault Secrets Officer sets and reads; Secrets User reads and cannot set")
    void theOfficerSetsAndTheUserReads() throws Exception {
        String vault = createVault(true, "[]");
        assign(vault, SECRETS_OFFICER);
        SecretClient client = client(vault);
        client.setSecret("db-password", "s3cret");
        assertEquals("s3cret", client.getSecret("db-password").getValue());

        String readOnly = createVault(true, "[]");
        assign(readOnly, SECRETS_USER);
        SecretClient reader = client(readOnly);
        assertEquals(403, refusal(() -> reader.setSecret("db-password", "v")).getResponse().getStatusCode());
        assertEquals(0, reader.listPropertiesOfSecrets().stream().count());
    }

    @Test
    @DisplayName("a vault created with API version 2026-02-01 without the setting answers by roles")
    void aVaultCreatedWithoutTheSettingAnswersByRoles() throws Exception {
        String vault = createVault(null, "[{\"tenantId\":\"" + EntraTokens.TENANT + "\",\"objectId\":\""
                + principal + "\",\"permissions\":{\"secrets\":[\"all\"]}}]");
        SecretClient client = client(vault);
        HttpResponseException refused = refusal(() -> client.getSecret("db-password"));
        assertEquals(403, refused.getResponse().getStatusCode());
        assertTrue(refused.getMessage().contains("Caller is not authorized to perform action on resource."),
                refused.getMessage());

        assign(vault, SECRETS_OFFICER);
        client.setSecret("db-password", "s3cret");
        assertEquals("s3cret", client.getSecret("db-password").getValue());
    }

    @Test
    @DisplayName("a vault without RBAC authorization answers by its access policies")
    void aVaultWithoutRbacAnswersByItsAccessPolicies() throws Exception {
        SecretClient denied = client(createVault(false, "[]"));
        HttpResponseException refused = refusal(() -> denied.getSecret("db-password"));
        assertEquals(403, refused.getResponse().getStatusCode());
        assertTrue(refused.getMessage().contains("does not have secrets get permission on key vault"),
                refused.getMessage());

        SecretClient allowed = client(createVault(false, "[{\"tenantId\":\"" + EntraTokens.TENANT
                + "\",\"objectId\":\"" + principal + "\",\"permissions\":{\"secrets\":[\"get\",\"set\"]}}]"));
        allowed.setSecret("db-password", "s3cret");
        assertEquals("s3cret", allowed.getSecret("db-password").getValue());
    }
}
