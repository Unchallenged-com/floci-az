package io.floci.az.compat;

import com.azure.core.credential.AccessToken;
import com.azure.core.credential.TokenCredential;
import com.azure.core.credential.TokenRequestContext;
import com.azure.core.http.HttpHeaderName;
import com.azure.core.http.HttpPipeline;
import com.azure.core.http.HttpPipelineBuilder;
import com.azure.core.management.AzureEnvironment;
import com.azure.core.management.exception.ManagementException;
import com.azure.core.management.profile.AzureProfile;
import com.azure.identity.ClientSecretCredentialBuilder;
import com.azure.resourcemanager.resources.ResourceManager;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * The resource manager SDK, with an Entra credential, against an emulator started with
 * {@code parity-overrides.strict-arm-roles} and the dev app's service principal as a bootstrap owner: an application
 * that holds no role gets Azure's {@code AuthorizationFailed}, as a {@link ManagementException}; once it holds
 * Contributor on the subscription it creates a resource group, and once that assignment is removed it is refused
 * again. Skipped when a caller without a role is served (the switch is off).
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@DisplayName("ARM: the resource manager SDK under strict-arm-roles")
class ArmRoleAssignmentsCompatibilityTest {

    private static final String SUBSCRIPTION = "00000000-0000-0000-0000-000000000001";
    private static final String CONTRIBUTOR = "b24988ac-6180-42a0-ab88-20f7382dd24c";
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final HttpClient HTTP = HttpClient.newHttpClient();

    private final String clientId = UUID.randomUUID().toString();
    private String principal;
    private String adminBearer;
    private ResourceManager manager;

    @BeforeAll
    void setup() throws Exception {
        EmulatorConfig.assumeEmulatorRunning();
        adminBearer = EntraTokens.bearer(EntraTokens.ARM_SCOPE);
        TokenCredential credential = new ClientSecretCredentialBuilder()
                .tenantId(EntraTokens.TENANT)
                .clientId(clientId)
                .clientSecret("any")
                .authorityHost(EmulatorConfig.httpBase().replaceFirst("^http://", "https://"))
                .disableInstanceDiscovery()
                .addPolicy(new EmulatorConfig.ForceHttpPolicy())
                .build();
        AccessToken token = credential.getToken(new TokenRequestContext().addScopes(EntraTokens.ARM_SCOPE))
                .block(Duration.ofSeconds(30));
        principal = JSON.readTree(Base64.getUrlDecoder().decode(token.getToken().split("\\.")[1])).get("oid")
                .asText();

        Map<String, String> endpoints = new HashMap<>(AzureEnvironment.AZURE.getEndpoints());
        endpoints.put("resourceManagerEndpointUrl", EmulatorConfig.httpBase() + "/");
        endpoints.put("managementEndpointUrl", EmulatorConfig.httpBase() + "/");
        AzureProfile profile = new AzureProfile(EntraTokens.TENANT, SUBSCRIPTION, new AzureEnvironment(endpoints));
        // The SDK's bearer policy insists on https; the emulator here is plain http, so the token is set directly.
        HttpPipeline pipeline = new HttpPipelineBuilder()
                .policies((context, next) -> {
                    context.getHttpRequest().setHeader(HttpHeaderName.AUTHORIZATION,
                            "Bearer " + token.getToken());
                    return next.process();
                })
                .build();
        manager = ResourceManager.authenticate(pipeline, profile).withSubscription(SUBSCRIPTION);

        String probe = "rbac-sdk-probe-" + UUID.randomUUID().toString().substring(0, 8);
        boolean served;
        try {
            manager.resourceGroups().define(probe).withRegion("eastus").create();
            served = true;
        } catch (ManagementException e) {
            served = false;
        }
        assumeTrue(!served, "strict-arm-roles is off: a caller with no role created a resource group");
    }

    private String assignContributor() throws Exception {
        String id = "/subscriptions/" + SUBSCRIPTION + "/providers/Microsoft.Authorization/roleAssignments/"
                + UUID.randomUUID();
        String body = "{\"properties\":{\"roleDefinitionId\":\"/subscriptions/" + SUBSCRIPTION
                + "/providers/Microsoft.Authorization/roleDefinitions/" + CONTRIBUTOR + "\",\"principalId\":\""
                + principal + "\"}}";
        send(HttpRequest.newBuilder(URI.create(EmulatorConfig.httpBase() + id + "?api-version=2022-04-01"))
                .header("Authorization", adminBearer).header("Content-Type", "application/json")
                .PUT(HttpRequest.BodyPublishers.ofString(body)));
        return id;
    }

    private void unassign(String id) throws Exception {
        send(HttpRequest.newBuilder(URI.create(EmulatorConfig.httpBase() + id + "?api-version=2022-04-01"))
                .header("Authorization", adminBearer).DELETE());
    }

    private static void send(HttpRequest.Builder request) throws Exception {
        HttpResponse<String> response = HTTP.send(request.build(), BodyHandlers.ofString(StandardCharsets.UTF_8));
        assertTrue(response.statusCode() < 300, response.statusCode() + " " + response.body());
    }

    @Test
    @DisplayName("without a role, creating a resource group is 403 AuthorizationFailed")
    void withoutARoleTheSdkGetsAuthorizationFailed() {
        String name = "rbac-sdk-none-" + UUID.randomUUID().toString().substring(0, 8);
        ManagementException refused = assertThrows(ManagementException.class,
                () -> manager.resourceGroups().define(name).withRegion("eastus").create());
        assertEquals(403, refused.getResponse().getStatusCode());
        assertEquals("AuthorizationFailed", refused.getValue().getCode());
        assertTrue(refused.getValue().getMessage().contains("with object id '" + principal + "'"),
                refused.getValue().getMessage());
        assertTrue(refused.getValue().getMessage().contains(
                "'Microsoft.Resources/subscriptions/resourcegroups/write'"), refused.getValue().getMessage());
    }

    @Test
    @DisplayName("Contributor on the subscription creates a resource group; removing it cuts the caller off")
    void contributorCreatesAndRemovingTheAssignmentCutsTheCallerOff() throws Exception {
        String assignment = assignContributor();
        String name = "rbac-sdk-contrib-" + UUID.randomUUID().toString().substring(0, 8);
        manager.resourceGroups().define(name).withRegion("eastus").create();
        assertEquals(name, manager.resourceGroups().getByName(name).name());

        unassign(assignment);

        ManagementException refused = assertThrows(ManagementException.class,
                () -> manager.resourceGroups().getByName(name));
        assertEquals("AuthorizationFailed", refused.getValue().getCode());
    }
}
