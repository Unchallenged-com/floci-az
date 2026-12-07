package io.floci.az.services.blob;

import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.Response;
import io.restassured.response.ValidatableResponse;
import io.restassured.specification.RequestSpecification;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.allOf;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.nullValue;
import static org.hamcrest.Matchers.startsWith;

/**
 * A container's public access level, as Configure anonymous read access for containers and blobs describes it: taken
 * at Create Container and Set Container ACL, reported by Get Container Properties, List Containers and the ARM
 * container, and, with {@code parity-overrides.strict-anonymous-access}, the only way an anonymous request is served.
 * A request without an {@code Authorization} header or a SAS is anonymous; the owner's requests here carry a Shared Key
 * header, which the emulator honors without {@code strict-storage-keys}.
 */
@QuarkusTest
@TestProfile(BlobPublicAccessTest.Strict.class)
@DisplayName("Blob: container public access levels and anonymous requests under strict-anonymous-access")
class BlobPublicAccessTest {

    private static final String ARM = "/subscriptions/sub-public-access/resourceGroups/rg-public-access"
            + "/providers/Microsoft.Storage/storageAccounts/";
    private static final String API = "?api-version=2025-08-01";
    /** A service version that answers anonymous refusals with the bearer challenge (2019-12-12 and later). */
    private static final String VERSION = "2025-01-05";
    /** A version older than the bearer challenge. */
    private static final String OLD_VERSION = "2019-07-07";

    public static class Strict implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of("floci-az.parity-overrides.strict-anonymous-access", "true");
        }
    }

    @Test
    void aBlobLevelContainerServesAnonymousBlobReadsAndNothingElse() {
        String account = "pablob";
        createAccount(account, true);
        String container = "/" + account + "/images";
        owner(account).header("x-ms-blob-public-access", "blob").queryParam("restype", "container")
                .put(container).then().statusCode(201);
        owner(account).header("x-ms-blob-type", "BlockBlob").header("x-ms-meta-owner", "ops").body("payload")
                .put(container + "/logo.png").then().statusCode(201);

        anonymous().get(container + "/logo.png").then().statusCode(200).body(equalTo("payload"));
        anonymous().head(container + "/logo.png").then().statusCode(200);
        anonymous().queryParam("comp", "metadata").get(container + "/logo.png").then().statusCode(200)
                .header("x-ms-meta-owner", "ops");
        anonymous().queryParam("comp", "blocklist").get(container + "/logo.png").then().statusCode(200);
        anonymous().get(container + "/missing.png").then().statusCode(404)
                .header("x-ms-error-code", "BlobNotFound");

        challenged(anonymous().queryParam("comp", "blocklist").queryParam("blocklisttype", "uncommitted")
                .get(container + "/logo.png"));
        challenged(anonymous().queryParams("restype", "container", "comp", "list").get(container));
        challenged(anonymous().queryParam("restype", "container").get(container));
        challenged(anonymous().header("x-ms-blob-type", "BlockBlob").body("defaced").put(container + "/logo.png"));
        challenged(anonymous().delete(container + "/logo.png"));
        owner(account).get(container + "/logo.png").then().statusCode(200).body(equalTo("payload"));
    }

    @Test
    void aContainerLevelContainerAlsoServesItsPropertiesAndItsBlobListButNotTheAccount() {
        String account = "pacontainer";
        createAccount(account, true);
        String container = "/" + account + "/public";
        owner(account).header("x-ms-blob-public-access", "container").queryParam("restype", "container")
                .put(container).then().statusCode(201);
        owner(account).header("x-ms-blob-type", "BlockBlob").body("report").put(container + "/report.csv")
                .then().statusCode(201);

        anonymous().queryParams("restype", "container", "comp", "list").get(container).then().statusCode(200)
                .body(containsString("<Name>report.csv</Name>"));
        anonymous().queryParam("restype", "container").get(container).then().statusCode(200)
                .header("x-ms-blob-public-access", "container");
        anonymous().get(container + "/report.csv").then().statusCode(200).body(equalTo("report"));

        challenged(anonymous().queryParam("comp", "list").get("/" + account));
        challenged(anonymous().queryParams("restype", "container", "comp", "acl").get(container));
        challenged(anonymous().queryParams("restype", "container", "comp", "acl").put(container));
        challenged(anonymous().queryParam("restype", "container").delete(container));
        owner(account).queryParam("restype", "container").get(container).then().statusCode(200);
    }

    @Test
    void aPrivateContainerRefusesAnonymousReadsByTheRequestVersion() {
        String account = "paprivate";
        createAccount(account, true);
        String container = "/" + account + "/private";
        owner(account).queryParam("restype", "container").put(container).then().statusCode(201);
        owner(account).header("x-ms-blob-type", "BlockBlob").body("secret").put(container + "/secret.txt")
                .then().statusCode(201);

        challenged(anonymous().get(container + "/secret.txt"));
        // Without the bearer challenge (no version, or one before 2019-12-12), an account that allows public access
        // answers 404, for a container that exists or not.
        notFound(given().get(container + "/secret.txt"));
        notFound(given().header("x-ms-version", OLD_VERSION).get(container + "/secret.txt"));
        notFound(given().get("/" + account + "/nothing/secret.txt"));
        owner(account).get(container + "/secret.txt").then().statusCode(200).body(equalTo("secret"));
    }

    @Test
    void anAnonymousRequestWithoutAVersionIsAnsweredByTheDefaultServiceVersion() {
        String account = "padefault";
        createAccount(account, true);
        String blob = "/" + account + "/private/secret.txt";
        owner(account).queryParam("restype", "container").put("/" + account + "/private").then().statusCode(201);
        owner(account).header("x-ms-blob-type", "BlockBlob").body("secret").put(blob).then().statusCode(201);
        String other = "/padefaultother/private/secret.txt";
        createAccount("padefaultother", true);
        owner("padefaultother").queryParam("restype", "container").put("/padefaultother/private").then()
                .statusCode(201);
        notFound(given().get(blob));

        setServiceProperties(account, "<DefaultServiceVersion>" + VERSION + "</DefaultServiceVersion>")
                .then().statusCode(202);

        serviceProperties(account).body(containsString("<DefaultServiceVersion>" + VERSION
                + "</DefaultServiceVersion>"));
        challenged(given().get(blob));
        notFound(given().header("x-ms-version", OLD_VERSION).get(blob));
        notFound(given().get(other));

        // "If you omit a root element, the existing settings for the service for that functionality are preserved."
        setServiceProperties(account, "<HourMetrics><Version>1.0</Version><Enabled>false</Enabled>"
                + "<RetentionPolicy><Enabled>false</Enabled></RetentionPolicy></HourMetrics>").then().statusCode(202);
        serviceProperties(account).body(containsString("<DefaultServiceVersion>" + VERSION
                + "</DefaultServiceVersion>"));
        challenged(given().get(blob));

        setServiceProperties(account, "<DefaultServiceVersion>" + OLD_VERSION + "</DefaultServiceVersion>")
                .then().statusCode(202);
        notFound(given().get(blob));
    }

    @Test
    void aDefaultServiceVersionThatIsNoServiceVersionIsRefused() {
        String account = "padefaultbad";
        createAccount(account, true);

        for (String value : new String[] {"latest", "2008-10-26", "2025-1-5", ""}) {
            setServiceProperties(account, "<DefaultServiceVersion>" + value + "</DefaultServiceVersion>")
                    .then().statusCode(400).header("x-ms-error-code", "InvalidXmlNodeValue");
        }
        serviceProperties(account).body(not(containsString("DefaultServiceVersion")));
        setServiceProperties(account, "<DefaultServiceVersion>2008-10-27</DefaultServiceVersion>")
                .then().statusCode(202);
    }

    @Test
    void theAccountSettingOverridesTheContainersAndRefusesOpeningThem() {
        String account = "paaccount";
        createAccount(account, true);
        String container = "/" + account + "/shared";
        owner(account).header("x-ms-blob-public-access", "blob").queryParam("restype", "container")
                .put(container).then().statusCode(201);
        owner(account).header("x-ms-blob-type", "BlockBlob").body("shared").put(container + "/file.txt")
                .then().statusCode(201);
        anonymous().get(container + "/file.txt").then().statusCode(200);

        setAllowBlobPublicAccess(account, false);
        notPermitted(given().get(container + "/file.txt"), 409);
        // With the bearer challenge, a container still configured public answers 403 rather than 401.
        notPermitted(anonymous().get(container + "/file.txt"), 403);
        notPermitted(containerAcl(owner(account)).header("x-ms-blob-public-access", "container").put(container), 409);
        notPermitted(owner(account).header("x-ms-blob-public-access", "blob").queryParam("restype", "container")
                .put("/" + account + "/another"), 409);
        owner(account).queryParam("restype", "container").get("/" + account + "/another").then().statusCode(404);
        // Private containers are still created, and their anonymous refusals keep the bearer challenge.
        owner(account).queryParam("restype", "container").put("/" + account + "/closed").then().statusCode(201);
        challenged(anonymous().get("/" + account + "/closed/file.txt"));

        setAllowBlobPublicAccess(account, true);
        anonymous().get(container + "/file.txt").then().statusCode(200).body(equalTo("shared"));

        // Closing the container is allowed whatever the account says.
        setAllowBlobPublicAccess(account, false);
        containerAcl(owner(account)).put(container).then().statusCode(200);
        setAllowBlobPublicAccess(account, true);
        challenged(anonymous().get(container + "/file.txt"));
    }

    @Test
    void anAccountCreatedWithoutTheSettingDisallowsPublicAccess() {
        String account = "padefault";
        given().contentType("application/json").body("{\"location\":\"eastus\"}")
                .put(ARM + account + API).then().statusCode(200);
        notPermitted(owner(account).header("x-ms-blob-public-access", "container")
                .queryParam("restype", "container").put("/" + account + "/open"), 409);
    }

    @Test
    void anAccountArmDoesNotKnowIsGovernedByItsContainersAlone() {
        String account = "padataplaneonly";
        String container = "/" + account + "/assets";
        owner(account).header("x-ms-blob-public-access", "blob").queryParam("restype", "container")
                .put(container).then().statusCode(201);
        owner(account).header("x-ms-blob-type", "BlockBlob").body("asset").put(container + "/a.js")
                .then().statusCode(201);
        anonymous().get(container + "/a.js").then().statusCode(200).body(equalTo("asset"));
        challenged(anonymous().queryParams("restype", "container", "comp", "list").get(container));
    }

    @Test
    void theLevelIsTakenAtCreationAndReportedWhereAzureReportsIt() {
        String account = "pareport";
        createAccount(account, true);
        owner(account).header("x-ms-blob-public-access", "container").queryParam("restype", "container")
                .put("/" + account + "/open").then().statusCode(201);
        owner(account).header("x-ms-blob-public-access", "blob").queryParam("restype", "container")
                .put("/" + account + "/blobs").then().statusCode(201);
        owner(account).queryParam("restype", "container").put("/" + account + "/closed").then().statusCode(201);
        owner(account).header("x-ms-blob-public-access", "everyone").queryParam("restype", "container")
                .put("/" + account + "/invalid").then().statusCode(400)
                .header("x-ms-error-code", "InvalidHeaderValue");
        owner(account).queryParam("restype", "container").get("/" + account + "/invalid").then().statusCode(404);

        owner(account).queryParam("restype", "container").get("/" + account + "/open").then().statusCode(200)
                .header("x-ms-blob-public-access", "container");
        owner(account).queryParam("restype", "container").get("/" + account + "/blobs").then().statusCode(200)
                .header("x-ms-blob-public-access", "blob");
        owner(account).queryParam("restype", "container").get("/" + account + "/closed").then().statusCode(200)
                .header("x-ms-blob-public-access", nullValue());
        containerAcl(owner(account)).get("/" + account + "/open").then().statusCode(200)
                .header("x-ms-blob-public-access", "container");

        String listing = owner(account).queryParam("comp", "list").get("/" + account).then().statusCode(200)
                .extract().asString();
        assertThat(listing, allOf(
                containsString("<Name>open</Name><Properties>"),
                containsString("<PublicAccess>container</PublicAccess>"),
                containsString("<PublicAccess>blob</PublicAccess>")));
        String closed = listing.substring(listing.indexOf("<Name>closed</Name>"));
        closed = closed.substring(0, closed.indexOf("</Container>"));
        assertThat(closed, not(containsString("PublicAccess")));
    }

    @Test
    void theArmContainerSetsAndReportsTheLevelOfTheDataPlaneContainer() {
        String account = "paarm";
        createAccount(account, true);
        String arm = ARM + account + "/blobServices/default/containers/";
        given().contentType("application/json").body("{\"properties\":{\"publicAccess\":\"Blob\"}}")
                .put(arm + "fromarm" + API).then().statusCode(201).body("properties.publicAccess", equalTo("Blob"));
        containerAcl(owner(account)).get("/" + account + "/fromarm").then().statusCode(200)
                .header("x-ms-blob-public-access", "blob");

        containerAcl(owner(account)).header("x-ms-blob-public-access", "container").put("/" + account + "/fromarm")
                .then().statusCode(200);
        given().get(arm + "fromarm" + API).then().statusCode(200)
                .body("properties.publicAccess", equalTo("Container"));

        given().contentType("application/json").body("{\"properties\":{\"publicAccess\":\"None\"}}")
                .put(arm + "fromarm" + API).then().statusCode(200).body("properties.publicAccess", equalTo("None"));
        owner(account).queryParam("restype", "container").get("/" + account + "/fromarm").then().statusCode(200)
                .header("x-ms-blob-public-access", nullValue());

        given().contentType("application/json").body("{}").put(arm + "plain" + API).then().statusCode(201)
                .body("properties.publicAccess", equalTo("None"));
    }

    private static void createAccount(String account, boolean allowBlobPublicAccess) {
        given().contentType("application/json")
                .body("{\"location\":\"eastus\",\"properties\":{\"allowBlobPublicAccess\":" + allowBlobPublicAccess
                        + "}}")
                .put(ARM + account + API).then().statusCode(200);
    }

    private static void setAllowBlobPublicAccess(String account, boolean allowed) {
        given().contentType("application/json")
                .body("{\"properties\":{\"allowBlobPublicAccess\":" + allowed + "}}")
                .patch(ARM + account + API).then().statusCode(200)
                .body("properties.allowBlobPublicAccess", equalTo(allowed));
    }

    /** The account owner's request: any well-formed Shared Key header is honored without strict-storage-keys. */
    private static RequestSpecification owner(String account) {
        return given().header("Authorization", "SharedKey " + account + ":c2lnbmF0dXJl")
                .header("x-ms-version", VERSION);
    }

    /** An anonymous request at a version with the bearer challenge. */
    private static RequestSpecification anonymous() {
        return given().header("x-ms-version", VERSION);
    }

    /** Set Blob Service Properties with the given root elements only. */
    private static Response setServiceProperties(String account, String elements) {
        return owner(account).queryParams("restype", "service", "comp", "properties").contentType("application/xml")
                .body("<?xml version=\"1.0\" encoding=\"utf-8\"?><StorageServiceProperties>" + elements
                        + "</StorageServiceProperties>")
                .put("/" + account);
    }

    private static ValidatableResponse serviceProperties(String account) {
        return owner(account).queryParams("restype", "service", "comp", "properties").get("/" + account)
                .then().statusCode(200);
    }

    private static RequestSpecification containerAcl(RequestSpecification request) {
        return request.queryParam("restype", "container").queryParam("comp", "acl");
    }

    /** "the service returns error code 401 (Unauthorized)" with the bearer challenge of Authorize with Entra ID. */
    private static ValidatableResponse challenged(Response response) {
        return response.then().statusCode(401)
                .header("x-ms-error-code", "NoAuthenticationInformation")
                .header("WWW-Authenticate", allOf(startsWith("Bearer authorization_uri="),
                        containsString("/oauth2/authorize"), containsString(" resource_id=https://storage.azure.com")))
                .body(containsString("<Code>NoAuthenticationInformation</Code>"))
                .body(containsString("Server failed to authenticate the request. Please refer to the information "
                        + "in the www-authenticate header.\nRequestId:"));
    }

    private static void notFound(Response response) {
        response.then().statusCode(404)
                .header("x-ms-error-code", "ResourceNotFound")
                .body(containsString("<Code>ResourceNotFound</Code>"))
                .body(containsString("The specified resource does not exist."));
    }

    private static void notPermitted(Response response, int status) {
        response.then().statusCode(status)
                .header("x-ms-error-code", "PublicAccessNotPermitted")
                .body(containsString("<Code>PublicAccessNotPermitted</Code>"))
                .body(containsString("Public access is not permitted on this storage account."));
    }
}
