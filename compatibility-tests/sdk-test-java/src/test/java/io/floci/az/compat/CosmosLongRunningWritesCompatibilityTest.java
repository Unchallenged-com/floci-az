package io.floci.az.compat;

import com.azure.core.http.HttpClient;
import com.azure.core.http.HttpPipelineBuilder;
import com.azure.core.management.exception.ManagementException;
import com.azure.resourcemanager.cosmos.fluent.CosmosDBManagementClient;
import com.azure.resourcemanager.cosmos.fluent.models.DatabaseAccountListKeysResultInner;
import com.azure.resourcemanager.cosmos.fluent.models.SqlRoleAssignmentGetResultsInner;
import com.azure.resourcemanager.cosmos.fluent.models.SqlRoleDefinitionGetResultsInner;
import com.azure.resourcemanager.cosmos.implementation.CosmosDBManagementClientBuilder;
import com.azure.resourcemanager.cosmos.models.DatabaseAccountRegenerateKeyParameters;
import com.azure.resourcemanager.cosmos.models.KeyKind;
import com.azure.resourcemanager.cosmos.models.Permission;
import com.azure.resourcemanager.cosmos.models.RoleDefinitionType;
import com.azure.resourcemanager.cosmos.models.SqlRoleAssignmentCreateUpdateParameters;
import com.azure.resourcemanager.cosmos.models.SqlRoleDefinitionCreateUpdateParameters;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse.BodyHandlers;
import java.time.Duration;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The generated Cosmos DB management client drives the writes Azure runs as long-running operations, regenerating a
 * key and writing a custom data-plane role definition and an assignment to it, through its pollers to their result.
 * The poll interval is shortened, as the emulator's operations have already succeeded.
 */
@DisplayName("Cosmos DB: long-running management writes through the management SDK")
class CosmosLongRunningWritesCompatibilityTest {

    private static final String BASE = EmulatorConfig.httpBase();
    private static final String SUBSCRIPTION = "00000000-0000-0000-0000-000000000001";
    private static final String SUFFIX = UUID.randomUUID().toString().substring(0, 8);
    private static final String RG = "cosmos-lro-rg-" + SUFFIX;
    private static final String ACCOUNT = "cosmos-lro-" + SUFFIX;
    private static final String PREFIX = "Microsoft.DocumentDB/databaseAccounts/";

    private static final java.net.http.HttpClient HTTP = java.net.http.HttpClient.newHttpClient();
    private static CosmosDBManagementClient client;

    @BeforeAll
    static void setup() throws Exception {
        EmulatorConfig.assumeEmulatorRunning();
        put("/subscriptions/" + SUBSCRIPTION + "/resourceGroups/" + RG + "?api-version=2021-04-01",
                "{\"location\": \"eastus\"}");
        put(accountPath() + "?api-version=2024-05-15", "{\"location\": \"eastus\", \"kind\": \"GlobalDocumentDB\","
                + " \"properties\": {\"databaseAccountOfferType\": \"Standard\","
                + " \"locations\": [{\"locationName\": \"East US\", \"failoverPriority\": 0}]}}");
        client = new CosmosDBManagementClientBuilder()
                .endpoint(BASE)
                .subscriptionId(SUBSCRIPTION)
                .pipeline(new HttpPipelineBuilder().httpClient(HttpClient.createDefault()).build())
                .defaultPollInterval(Duration.ofMillis(100))
                .buildClient();
    }

    @AfterAll
    static void cleanup() throws Exception {
        if (client != null) {
            HTTP.send(HttpRequest.newBuilder(URI.create(BASE + "/subscriptions/" + SUBSCRIPTION + "/resourceGroups/"
                    + RG + "?api-version=2021-04-01")).DELETE().build(), BodyHandlers.discarding());
        }
    }

    private static String accountPath() {
        return "/subscriptions/" + SUBSCRIPTION + "/resourceGroups/" + RG + "/providers/Microsoft.DocumentDB/"
                + "databaseAccounts/" + ACCOUNT;
    }

    private static void put(String path, String body) throws Exception {
        int status = HTTP.send(HttpRequest.newBuilder(URI.create(BASE + path)).header("Content-Type",
                "application/json").PUT(HttpRequest.BodyPublishers.ofString(body)).build(),
                BodyHandlers.discarding()).statusCode();
        assertTrue(status == 200 || status == 201, path + ": " + status);
    }

    @Test
    @DisplayName("regenerating a key completes, and only that key changes")
    void regeneratingAKeyCompletes() {
        DatabaseAccountListKeysResultInner before = client.getDatabaseAccounts().listKeys(RG, ACCOUNT);
        client.getDatabaseAccounts().regenerateKey(RG, ACCOUNT,
                new DatabaseAccountRegenerateKeyParameters().withKeyKind(KeyKind.SECONDARY));
        DatabaseAccountListKeysResultInner after = client.getDatabaseAccounts().listKeys(RG, ACCOUNT);
        assertNotEquals(before.secondaryMasterKey(), after.secondaryMasterKey());
        assertEquals(before.primaryMasterKey(), after.primaryMasterKey());
    }

    @Test
    @DisplayName("a custom role definition and an assignment to it are written, read and deleted")
    void aCustomDefinitionAndItsAssignmentAreWrittenAndDeleted() {
        String definitionId = UUID.randomUUID().toString();
        SqlRoleDefinitionGetResultsInner definition = client.getSqlResources().createUpdateSqlRoleDefinition(
                definitionId, RG, ACCOUNT, new SqlRoleDefinitionCreateUpdateParameters()
                        .withRoleName("item-reader")
                        .withType(RoleDefinitionType.CUSTOM_ROLE)
                        .withAssignableScopes(List.of(accountPath()))
                        .withPermissions(List.of(new Permission().withDataActions(List.of(
                                PREFIX + "readMetadata", PREFIX + "sqlDatabases/containers/items/read")))));
        assertEquals("item-reader", definition.roleName());
        assertEquals(RoleDefinitionType.CUSTOM_ROLE, definition.typePropertiesType());
        assertEquals(List.of(accountPath()), definition.assignableScopes());

        String principal = UUID.randomUUID().toString();
        String assignmentId = UUID.randomUUID().toString();
        SqlRoleAssignmentGetResultsInner assignment = client.getSqlResources().createUpdateSqlRoleAssignment(
                assignmentId, RG, ACCOUNT, new SqlRoleAssignmentCreateUpdateParameters()
                        .withRoleDefinitionId(definition.id()).withScope(accountPath()).withPrincipalId(principal));
        assertEquals(principal, assignment.principalId());
        assertEquals(definition.id(), assignment.roleDefinitionId());

        client.getSqlResources().deleteSqlRoleAssignment(assignmentId, RG, ACCOUNT);
        client.getSqlResources().deleteSqlRoleDefinition(definitionId, RG, ACCOUNT);
        ManagementException gone = assertThrows(ManagementException.class,
                () -> client.getSqlResources().getSqlRoleDefinition(definitionId, RG, ACCOUNT));
        assertEquals(404, gone.getResponse().getStatusCode());
    }
}
