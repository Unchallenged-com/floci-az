package io.floci.az.core.auth;

import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.Response;
import io.restassured.specification.RequestSpecification;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.allOf;
import static org.hamcrest.Matchers.anyOf;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.nullValue;
import static org.hamcrest.Matchers.startsWith;

/**
 * Queue and Table have no anonymous access: Authorize requests to Azure Storage lists "Anonymous public read access"
 * as "Not supported" for both. With {@code parity-overrides.strict-anonymous-access}, an anonymous request to either
 * (neither an {@code Authorization} header nor a SAS) is refused, with the bearer challenge from the version that has
 * it. The owner's requests here carry a Shared Key header, which the emulator honors without
 * {@code strict-storage-keys}.
 */
@QuarkusTest
@TestProfile(QueueTableAnonymousAccessTest.Strict.class)
@DisplayName("Queue and Table: anonymous requests under strict-anonymous-access")
class QueueTableAnonymousAccessTest {

    private static final String VERSION = "2025-01-05";
    private static final String MESSAGE = "Server failed to authenticate the request. Please refer to the information "
            + "in the www-authenticate header.\nRequestId:";
    private static final String CHALLENGE = "Bearer authorization_uri=https?://[^ ]+/"
            + "00000000-0000-0000-0000-000000000002/oauth2/authorize resource_id=https://storage\\.azure\\.com";

    public static class Strict implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of("floci-az.parity-overrides.strict-anonymous-access", "true");
        }
    }

    @Test
    void anAnonymousQueueRequestIsChallengedFromVersion20191212() {
        String account = "/anonqueue-queue";
        owner(account).put(account + "/private").then().statusCode(201);
        owner(account).body("<QueueMessage><MessageText>secret</MessageText></QueueMessage>")
                .post(account + "/private/messages").then().statusCode(201);

        for (String version : new String[] {"2019-12-12", VERSION}) {
            queueChallenged(anonymous(version).queryParam("comp", "list").get(account));
            queueChallenged(anonymous(version).queryParam("peekonly", "true").get(account + "/private/messages"));
            queueChallenged(anonymous(version).get(account + "/private/messages"));
            queueChallenged(anonymous(version).body("<QueueMessage><MessageText>forged</MessageText></QueueMessage>")
                    .post(account + "/private/messages"));
            queueChallenged(anonymous(version).put(account + "/created"));
            queueChallenged(anonymous(version).delete(account + "/private"));
        }

        owner(account).queryParam("comp", "metadata").get(account + "/created").then().statusCode(404);
        owner(account).queryParam("peekonly", "true").queryParam("numofmessages", "32")
                .get(account + "/private/messages").then().statusCode(200)
                .body(allOf(containsString("<MessageText>secret</MessageText>"), not(containsString("forged"))));
    }

    @Test
    void anAnonymousQueueRequestBeforeTheBearerChallengeIsRefused() {
        String account = "/anonqueueold-queue";

        for (RequestSpecification request : new RequestSpecification[] {given(), anonymous("2019-07-07")}) {
            request.queryParam("comp", "list").get(account).then().statusCode(403)
                    .header("x-ms-error-code", "AuthenticationFailed")
                    .header("WWW-Authenticate", nullValue())
                    .body(containsString("<Code>AuthenticationFailed</Code>"));
        }
    }

    @Test
    void anAnonymousTableRequestIsChallengedFromVersion20201206() {
        String account = "/anontable-table";
        table(owner(account)).body("{\"TableName\":\"private\"}").post(account + "/Tables").then().statusCode(201);

        for (String version : new String[] {"2020-12-06", VERSION}) {
            tableChallenged(table(anonymous(version)).get(account + "/Tables"));
            tableChallenged(table(anonymous(version)).get(account + "/private()"));
            tableChallenged(table(anonymous(version)).body("{\"PartitionKey\":\"p\",\"RowKey\":\"forged\"}")
                    .post(account + "/private"));
            tableChallenged(table(anonymous(version)).body("{\"TableName\":\"created\"}").post(account + "/Tables"));
        }

        table(owner(account)).get(account + "/Tables").then().statusCode(200)
                .body(not(containsString("created")));
        table(owner(account)).get(account + "/private()").then().statusCode(200)
                .body(not(containsString("forged")));
    }

    @Test
    void anAnonymousTableRequestBeforeTheBearerChallengeIsRefused() {
        String account = "/anontableold-table";

        for (RequestSpecification request : new RequestSpecification[] {
                given(), anonymous("2019-02-02"), anonymous("2020-10-02")}) {
            table(request).get(account + "/Tables").then().statusCode(403)
                    .header("x-ms-error-code", "AuthenticationFailed")
                    .header("WWW-Authenticate", nullValue())
                    .body("'odata.error'.code", equalTo("AuthenticationFailed"));
        }
    }

    @Test
    void aQueueOrTableSasIsNotTakenForAnAnonymousRequest() {
        // Without strict-storage-keys a SAS is not verified here: it is enough that it is not refused as anonymous.
        given().header("x-ms-version", VERSION)
                .queryParams("sv", "2022-11-02", "ss", "q", "srt", "s", "sp", "l", "se", "2099-01-01T00:00:00Z",
                        "sig", "c2lnbmF0dXJl")
                .queryParam("comp", "list").get("/anonsas-queue").then().statusCode(200);
    }

    @Test
    void anAnonymousPreflightRequestIsNotChallenged() {
        for (String path : new String[] {"/anonpreflight-queue/q", "/anonpreflight-table/Tables"}) {
            given().header("Origin", "https://www.contoso.com").header("Access-Control-Request-Method", "GET")
                    .options(path).then().statusCode(not(anyOf(equalTo(401), equalTo(403))));
        }
    }

    /** The account owner's request: any well-formed Shared Key header is honored without strict-storage-keys. */
    private static RequestSpecification owner(String path) {
        String account = path.substring(1, path.indexOf('-'));
        return given().header("Authorization", "SharedKey " + account + ":c2lnbmF0dXJl")
                .header("x-ms-version", VERSION);
    }

    private static RequestSpecification anonymous(String version) {
        return given().header("x-ms-version", version);
    }

    private static RequestSpecification table(RequestSpecification request) {
        return request.contentType("application/json").accept("application/json;odata=nometadata");
    }

    /** The bearer challenge of Authorize with Microsoft Entra ID, in the Queue service's XML error. */
    private static void queueChallenged(Response response) {
        String requestId = response.then().statusCode(401)
                .header("x-ms-error-code", "NoAuthenticationInformation")
                .header("WWW-Authenticate", matchesPattern(CHALLENGE))
                .extract().header("x-ms-request-id");
        response.then().body(containsString("<Code>NoAuthenticationInformation</Code><Message>" + MESSAGE
                + requestId + "\nTime:"));
    }

    /** The same challenge, in the Table service's OData error. */
    private static void tableChallenged(Response response) {
        String requestId = response.then().statusCode(401)
                .header("x-ms-error-code", "NoAuthenticationInformation")
                .header("WWW-Authenticate", matchesPattern(CHALLENGE))
                .body("'odata.error'.code", equalTo("NoAuthenticationInformation"))
                .extract().header("x-ms-request-id");
        response.then().body("'odata.error'.message.value", startsWith(MESSAGE + requestId + "\nTime:"));
    }
}
