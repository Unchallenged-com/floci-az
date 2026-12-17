package io.floci.az.compat;

import com.azure.core.credential.AccessToken;
import com.azure.core.credential.TokenCredential;
import com.azure.core.util.BinaryData;
import com.azure.data.tables.TableClient;
import com.azure.data.tables.TableClientBuilder;
import com.azure.data.tables.models.TableEntity;
import com.azure.data.tables.models.TableServiceException;
import com.azure.storage.blob.BlobContainerClient;
import com.azure.storage.blob.BlobServiceClientBuilder;
import com.azure.storage.blob.models.BlobStorageException;
import com.azure.storage.common.StorageSharedKeyCredential;
import com.azure.storage.file.datalake.DataLakeFileClient;
import com.azure.storage.file.datalake.DataLakeFileSystemClient;
import com.azure.storage.file.datalake.DataLakeServiceClientBuilder;
import com.azure.storage.file.datalake.models.DataLakeStorageException;
import com.azure.storage.file.datalake.models.PathPermissions;
import com.azure.storage.queue.QueueClient;
import com.azure.storage.queue.QueueClientBuilder;
import com.azure.storage.queue.models.QueueStorageException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import reactor.core.publisher.Mono;

import java.io.ByteArrayOutputStream;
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
 * The Blob, Data Lake, Queue and Tables SDKs, with an Entra credential, against an emulator started with
 * {@code parity-overrides.strict-storage-access} and {@code strict-data-roles}: each operation needs the role
 * Learn's tables name, and a refusal is {@code 403 AuthorizationPermissionMismatch}. Skipped when a token whose
 * principal holds no role lists an account's containers (the switches are off).
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@DisplayName("Storage: the Blob, Queue and Tables SDKs under strict-data-roles")
class StorageDataRolesCompatibilityTest {

    private static final String SUBSCRIPTION = "00000000-0000-0000-0000-000000000001";
    private static final String BLOB_READER = "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1";
    private static final String BLOB_CONTRIBUTOR = "ba92f5b4-2d11-453d-a403-e96b0029c9fe";
    private static final String QUEUE_CONTRIBUTOR = "974c5e8b-45b9-4653-ba55-5f855dd0fb88";
    private static final String TABLE_READER = "76199698-9eea-4c19-bc75-cec21354c6b6";
    private static final String TABLE_CONTRIBUTOR = "0a9a7e1f-b9d0-4cc4-a60d-0319b160aaa3";
    private static final String MISMATCH = "AuthorizationPermissionMismatch";
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final HttpClient HTTP = HttpClient.newHttpClient();

    private final String group = EmulatorConfig.httpBase() + "/subscriptions/" + SUBSCRIPTION
            + "/resourceGroups/storage-roles-sdk-rg";
    private String armBearer;
    private String principal;

    @BeforeAll
    void setup() throws Exception {
        EmulatorConfig.assumeEmulatorRunning();
        armBearer = "Bearer " + token(EntraTokens.ARM_SCOPE);
        send(HttpRequest.newBuilder(URI.create(group + "?api-version=2021-04-01")).header("Authorization", armBearer)
                .header("Content-Type", "application/json")
                .PUT(HttpRequest.BodyPublishers.ofString("{\"location\":\"eastus\"}")));
        String token = token("https://storage.azure.com/.default");
        principal = JSON.readTree(Base64.getUrlDecoder().decode(token.split("\\.")[1])).get("oid").asText();

        String probe = createAccount();
        int status = HTTP.send(HttpRequest.newBuilder(URI.create(EmulatorConfig.httpBase() + "/" + probe
                        + "?comp=list")).header("Authorization", "Bearer " + token)
                .header("x-ms-version", "2023-11-03").GET().build(), BodyHandlers.discarding()).statusCode();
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

    /** The SDKs' credential: a token for the first scope the SDK asks for, requested alone. */
    private static TokenCredential credential() {
        return context -> Mono.fromCallable(() -> new AccessToken(token(context.getScopes().get(0)),
                OffsetDateTime.now().plusMinutes(30)));
    }

    private static String send(HttpRequest.Builder request) throws Exception {
        HttpResponse<String> response = HTTP.send(request.build(), BodyHandlers.ofString(StandardCharsets.UTF_8));
        assertTrue(response.statusCode() < 300, response.statusCode() + " " + response.body());
        return response.body();
    }

    private String accountId(String account) {
        return group + "/providers/Microsoft.Storage/storageAccounts/" + account;
    }

    /** A new storage account; answers its name. */
    private String createAccount() throws Exception {
        return createAccount(false);
    }

    /** A new storage account, with a hierarchical namespace or not; answers its name. */
    private String createAccount(boolean hierarchical) throws Exception {
        String account = "rolesdk" + UUID.randomUUID().toString().replace("-", "").substring(0, 12);
        send(HttpRequest.newBuilder(URI.create(accountId(account) + "?api-version=2023-05-01"))
                .header("Authorization", armBearer).header("Content-Type", "application/json")
                .PUT(HttpRequest.BodyPublishers.ofString(
                        "{\"location\":\"eastus\",\"kind\":\"StorageV2\",\"sku\":{\"name\":\"Standard_LRS\"},"
                                + "\"properties\":{\"isHnsEnabled\":" + hierarchical + "}}")));
        return account;
    }

    /** Assigns {@code role} at {@code scope}, below the account's id; answers the assignment's id. */
    private String assign(String account, String scope, String role) throws Exception {
        String id = accountId(account) + scope + "/providers/Microsoft.Authorization/roleAssignments/"
                + UUID.randomUUID();
        send(HttpRequest.newBuilder(URI.create(id + "?api-version=2022-04-01"))
                .header("Authorization", armBearer).header("Content-Type", "application/json")
                .PUT(HttpRequest.BodyPublishers.ofString("{\"properties\":{\"roleDefinitionId\":\"/subscriptions/"
                        + SUBSCRIPTION + "/providers/Microsoft.Authorization/roleDefinitions/" + role
                        + "\",\"principalId\":\"" + principal + "\"}}")));
        return id;
    }

    private void unassign(String id) throws Exception {
        send(HttpRequest.newBuilder(URI.create(id + "?api-version=2022-04-01")).header("Authorization", armBearer)
                .DELETE());
    }

    private static String endpoint(String account, String suffix) {
        return (EmulatorConfig.httpBase() + "/" + account + suffix).replaceFirst("^http://", "https://");
    }

    private static BlobContainerClient container(String account, String name) {
        return new BlobServiceClientBuilder().endpoint(endpoint(account, "")).credential(credential())
                .addPolicy(new EmulatorConfig.ForceHttpPolicy()).buildClient().getBlobContainerClient(name);
    }

    @Test
    @DisplayName("Blob: a copy within the account needs read on its source")
    void copySourceRoles() throws Exception {
        String account = createAccount();
        String contributor = assign(account, "", BLOB_CONTRIBUTOR);
        BlobContainerClient source = container(account, "src");
        source.create();
        source.getBlobClient("report.csv").upload(BinaryData.fromString("a,b"));
        container(account, "dst").create();
        unassign(contributor);
        assign(account, "/blobServices/default/containers/dst", BLOB_CONTRIBUTOR);

        BlobContainerClient destination = container(account, "dst");
        String sourceUrl = source.getBlobClient("report.csv").getBlobUrl();
        BlobStorageException refused = assertThrows(BlobStorageException.class,
                () -> destination.getBlobClient("copy.csv").beginCopy(sourceUrl, null));
        assertEquals(403, refused.getStatusCode());
        assertEquals("CannotVerifyCopySource", refused.getErrorCode().toString());

        assign(account, "/blobServices/default/containers/src", BLOB_READER);
        destination.getBlobClient("copy.csv").beginCopy(sourceUrl, null).waitForCompletion();
        assertEquals("a,b", destination.getBlobClient("copy.csv").downloadContent().toString());
    }

    @Test
    @DisplayName("Blob: no role is AuthorizationPermissionMismatch; Contributor writes; Reader reads only")
    void blobRoles() throws Exception {
        String account = createAccount();
        BlobContainerClient denied = container(account, "data");
        BlobStorageException refused = assertThrows(BlobStorageException.class, denied::create);
        assertEquals(403, refused.getStatusCode());
        assertEquals(MISMATCH, refused.getErrorCode().toString());

        String contributor = assign(account, "", BLOB_CONTRIBUTOR);
        BlobContainerClient writer = container(account, "data");
        writer.create();
        writer.getBlobClient("report.csv").upload(BinaryData.fromString("a,b"));
        unassign(contributor);

        assign(account, "/blobServices/default/containers/data", BLOB_READER);
        BlobContainerClient reader = container(account, "data");
        assertEquals("a,b", reader.getBlobClient("report.csv").downloadContent().toString());
        BlobStorageException write = assertThrows(BlobStorageException.class,
                () -> reader.getBlobClient("other.csv").upload(BinaryData.fromString("x")));
        assertEquals(MISMATCH, write.getErrorCode().toString());
    }

    /** The account's first key, from ARM's listKeys. */
    private String key(String account) throws Exception {
        return JSON.readTree(send(HttpRequest.newBuilder(URI.create(accountId(account)
                        + "/listKeys?api-version=2023-05-01")).header("Authorization", armBearer)
                .POST(HttpRequest.BodyPublishers.noBody()))).get("keys").get(0).get("value").asText();
    }

    /** A Data Lake filesystem client on the account's {@code dfs} host, with an Entra credential. */
    private static DataLakeFileSystemClient fileSystem(String account, String name) {
        return fileSystem(account, name, new DataLakeServiceClientBuilder().credential(credential()));
    }

    /** A Data Lake filesystem client on the account's {@code dfs} host, signed with the account's key. */
    private DataLakeFileSystemClient keyFileSystem(String account, String name) throws Exception {
        return fileSystem(account, name,
                new DataLakeServiceClientBuilder().credential(new StorageSharedKeyCredential(account, key(account))));
    }

    private static DataLakeFileSystemClient fileSystem(String account, String name,
                                                       DataLakeServiceClientBuilder builder) {
        return builder.endpoint(endpoint("", "").replaceFirst("/$", ""))
                .addPolicy((context, next) -> {
                    context.getHttpRequest().setHeader("Host", account + ".dfs.core.windows.net");
                    return next.process();
                })
                .addPolicy(new EmulatorConfig.ForceHttpPolicy()).buildClient().getFileSystemClient(name);
    }

    @Test
    @DisplayName("Data Lake: no role is AuthorizationPermissionMismatch; Reader reads and cannot rename; Contributor renames")
    void dataLakeRoles() throws Exception {
        String account = createAccount(true);
        DataLakeStorageException refused = assertThrows(DataLakeStorageException.class,
                () -> fileSystem(account, "lake").create());
        assertEquals(403, refused.getStatusCode());
        assertEquals(MISMATCH, refused.getErrorCode());

        // Written with the account key: the principal neither owns the paths nor holds a role yet.
        DataLakeFileSystemClient writer = keyFileSystem(account, "lake");
        writer.create();
        DataLakeFileClient file = writer.createDirectory("dir").createFile("data.csv");
        file.append(BinaryData.fromString("a,b"), 0);
        file.flush(3, true);

        assign(account, "/blobServices/default/containers/lake", BLOB_READER);
        DataLakeFileClient read = fileSystem(account, "lake").getFileClient("dir/data.csv");
        ByteArrayOutputStream content = new ByteArrayOutputStream();
        read.read(content);
        assertEquals("a,b", content.toString(StandardCharsets.UTF_8));
        DataLakeStorageException rename = assertThrows(DataLakeStorageException.class,
                () -> read.rename(null, "dir/moved.csv"));
        assertEquals(403, rename.getStatusCode());
        assertEquals(MISMATCH, rename.getErrorCode());

        assign(account, "/blobServices/default/containers/lake", BLOB_CONTRIBUTOR);
        fileSystem(account, "lake").getFileClient("dir/data.csv").rename(null, "dir/moved.csv");
        assertTrue(fileSystem(account, "lake").getFileClient("dir/moved.csv").exists());
    }

    @Test
    @DisplayName("Data Lake: with no role, a path's owner reads it through its ACL until its permissions take read away")
    void dataLakeOwnerAcl() throws Exception {
        String account = createAccount(true);
        String contributor = assign(account, "", BLOB_CONTRIBUTOR);
        DataLakeFileSystemClient writer = fileSystem(account, "lake");
        writer.create();
        DataLakeFileClient file = writer.createDirectory("dir").createFile("data.csv");
        file.append(BinaryData.fromString("a,b"), 0);
        file.flush(3, true);
        unassign(contributor);

        DataLakeFileClient owned = fileSystem(account, "lake").getFileClient("dir/data.csv");
        assertEquals(principal, owned.getAccessControl().getOwner());
        ByteArrayOutputStream content = new ByteArrayOutputStream();
        owned.read(content);
        assertEquals("a,b", content.toString(StandardCharsets.UTF_8));

        owned.setPermissions(PathPermissions.parseOctal("0040"), null, null);
        DataLakeStorageException refused = assertThrows(DataLakeStorageException.class,
                () -> owned.read(new ByteArrayOutputStream()));
        assertEquals(403, refused.getStatusCode());
        assertEquals(MISMATCH, refused.getErrorCode());
    }

    @Test
    @DisplayName("Queue: no role is AuthorizationPermissionMismatch; Contributor sends and receives")
    void queueRoles() throws Exception {
        String account = createAccount();
        QueueClient denied = new QueueClientBuilder().endpoint(endpoint(account, "-queue")).queueName("jobs")
                .credential(credential()).addPolicy(new EmulatorConfig.ForceHttpPolicy()).buildClient();
        QueueStorageException refused = assertThrows(QueueStorageException.class, denied::create);
        assertEquals(403, refused.getStatusCode());
        assertEquals(MISMATCH, refused.getErrorCode().toString());

        assign(account, "", QUEUE_CONTRIBUTOR);
        QueueClient queue = new QueueClientBuilder().endpoint(endpoint(account, "-queue")).queueName("jobs")
                .credential(credential()).addPolicy(new EmulatorConfig.ForceHttpPolicy()).buildClient();
        queue.create();
        queue.sendMessage("hello");
        assertEquals("hello", queue.receiveMessage().getBody().toString());
    }

    @Test
    @DisplayName("Table: Contributor creates and inserts; Reader queries and cannot insert")
    void tableRoles() throws Exception {
        String account = createAccount();
        String contributor = assign(account, "", TABLE_CONTRIBUTOR);
        TableClient writer = new TableClientBuilder().endpoint(endpoint(account, "-table")).tableName("orders")
                .credential(credential()).addPolicy(new EmulatorConfig.ForceHttpPolicy()).buildClient();
        writer.createTable();
        writer.createEntity(new TableEntity("p", "r1").addProperty("amount", 3));
        unassign(contributor);

        assign(account, "/tableServices/default/tables/orders", TABLE_READER);
        TableClient reader = new TableClientBuilder().endpoint(endpoint(account, "-table")).tableName("orders")
                .credential(credential()).addPolicy(new EmulatorConfig.ForceHttpPolicy()).buildClient();
        assertEquals(1, reader.listEntities().stream().count());
        TableServiceException refused = assertThrows(TableServiceException.class,
                () -> reader.createEntity(new TableEntity("p", "r2")));
        assertEquals(403, refused.getResponse().getStatusCode());
        assertTrue(refused.getMessage().contains(MISMATCH), refused.getMessage());
    }
}
