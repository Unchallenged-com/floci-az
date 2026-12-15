package io.floci.az.services.graph;

import io.floci.az.services.entra.DirectoryEntitySet;
import io.floci.az.services.entra.DirectoryObject;
import io.floci.az.services.entra.EntraStore;
import io.floci.az.services.entra.GraphDirectoryStore;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.*;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

@QuarkusTest
class GraphUserCreateUpdateTest {

    private static final String TENANT = "00000000-0000-0000-0000-000000000002";
    private static final String TOKEN = "/" + TENANT + "/oauth2/v2.0/token";
    private static final String PASSWORD = "xWwvJ]6NMw+bWH-d";

    private final String run = UUID.randomUUID().toString().substring(0, 8);
    private final List<String> created = new ArrayList<>();

    @Inject
    GraphDirectoryStore store;

    @AfterEach
    void cleanUp() {
        created.forEach(id -> store.delete(TENANT, DirectoryEntitySet.USERS, id));
    }

    private String upn(String alias) {
        return alias + "-" + run + "@contoso.test";
    }

    private Map<String, Object> userBody(String alias) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("accountEnabled", true);
        body.put("displayName", "Adele Vance");
        body.put("mailNickname", "AdeleV");
        body.put("userPrincipalName", upn(alias));
        body.put("passwordProfile", Map.of("forceChangePasswordNextSignIn", false, "password", PASSWORD));
        return body;
    }

    private Response create(Map<String, Object> body) {
        Response response = given().contentType("application/json").body(body).when().post("/v1.0/users");
        if (response.statusCode() == 201) {
            created.add(response.path("id"));
        }
        return response;
    }

    private String createdId(String alias) {
        return create(userBody(alias)).then().statusCode(201).extract().path("id");
    }

    private Response patch(String idOrUpn, Map<String, Object> body) {
        return given().contentType("application/json").body(body).when().patch("/v1.0/users/" + idOrUpn);
    }

    @Test
    void createAnswersTheUserWithGraphsDefaultProperties() {
        Map<String, Object> body = userBody("adele");
        body.put("givenName", "Adele");
        body.put("jobTitle", "Product Marketing Manager");
        create(body).then().statusCode(201)
                .body("'@odata.context'", is("https://graph.microsoft.com/v1.0/$metadata#users/$entity"))
                .body("keySet()", contains("@odata.context", "id", "businessPhones", "displayName", "givenName",
                        "jobTitle", "mail", "mobilePhone", "officeLocation", "preferredLanguage", "surname",
                        "userPrincipalName"))
                .body("id", matchesPattern("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"))
                .body("businessPhones", empty())
                .body("displayName", is("Adele Vance"))
                .body("givenName", is("Adele"))
                .body("jobTitle", is("Product Marketing Manager"))
                .body("mail", nullValue())
                .body("userPrincipalName", is(upn("adele")));
    }

    @Test
    void aCreatedUserIsListedAndItsPasswordIsStoredOnlyAsAHash() {
        String id = createdId("listed");
        given().queryParam("$filter", "userPrincipalName eq '" + upn("listed") + "'")
                .when().get("/v1.0/users").then().statusCode(200).body("value.id", contains(id));
        DirectoryObject stored = store.get(TENANT, DirectoryEntitySet.USERS, id).orElseThrow();
        assertFalse(stored.props().path("passwordProfile").has("password"));
        assertTrue(stored.props().path("passwordProfile").has(GraphDirectoryStore.SECRET_HASH));
        assertFalse(stored.props().toString().contains(PASSWORD));
    }

    @ParameterizedTest
    @ValueSource(strings = {"accountEnabled", "displayName", "mailNickname", "passwordProfile", "userPrincipalName"})
    void createRequiresEveryPropertyTheReferenceMarksRequired(String property) {
        Map<String, Object> body = userBody("missing");
        body.remove(property);
        create(body).then().statusCode(400)
                .body("error.code", is("Request_BadRequest"))
                .body("error.message", is("A value is required for property '" + property + "' of resource 'User'."));
    }

    @Test
    void createRefusesAPasswordProfileWithoutAPassword() {
        Map<String, Object> body = userBody("nopassword");
        body.put("passwordProfile", Map.of("forceChangePasswordNextSignIn", true));
        create(body).then().statusCode(400)
                .body("error.message", is("Invalid value specified for property 'passwordProfile' of resource 'User'."));
    }

    @Test
    void createRefusesValuesOfTheWrongShape() {
        Map<String, Object> body = userBody("shape");
        body.put("accountEnabled", "yes");
        create(body).then().statusCode(400)
                .body("error.message", is("Invalid value specified for property 'accountEnabled' of resource 'User'."));
        body = userBody("shape");
        body.put("mailNickname", "has space");
        create(body).then().statusCode(400)
                .body("error.message", is("Invalid value specified for property 'mailNickname' of resource 'User'."));
        body = userBody("shape");
        body.put("displayName", "x".repeat(257));
        create(body).then().statusCode(400)
                .body("error.message", is("Invalid value specified for property 'displayName' of resource 'User'."));
    }

    @ParameterizedTest
    @ValueSource(strings = {"no-domain", "two@at@contoso.test", "dot.@contoso.test", "accent-é@contoso.test",
            "space here@contoso.test", "@contoso.test"})
    void createRefusesAUserPrincipalNameOutsideTheUsernamePolicy(String userPrincipalName) {
        Map<String, Object> body = userBody("upn");
        body.put("userPrincipalName", userPrincipalName);
        create(body).then().statusCode(400)
                .body("error.code", is("Request_BadRequest"))
                .body("error.message", is("Property userPrincipalName is invalid."));
    }

    @Test
    void createRefusesAUserPrincipalNameOverTheLengthLimits() {
        Map<String, Object> body = userBody("upn");
        body.put("userPrincipalName", "a".repeat(65) + "@contoso.test");
        create(body).then().statusCode(400).body("error.message", is("Property userPrincipalName is invalid."));
        body.put("userPrincipalName", "a@" + "b".repeat(46) + ".test");
        create(body).then().statusCode(400).body("error.message", is("Property userPrincipalName is invalid."));
    }

    @ParameterizedTest
    @ValueSource(strings = {"Short1!", "alllowercase", "ALLUPPER123", "lower-and-symbols", "Ünïcode-Pässword1"})
    void createRefusesAPasswordOutsideTheEntraPasswordPolicy(String password) {
        Map<String, Object> body = userBody("weak");
        body.put("passwordProfile", Map.of("password", password));
        create(body).then().statusCode(400)
                .body("error.code", is("Request_BadRequest"))
                .body("error.message", is("The specified password does not comply with password complexity "
                        + "requirements. Please provide a different password."));
    }

    @Test
    void createRefusesAUserPrincipalNameAnotherUserHasIgnoringCase() {
        createdId("taken");
        Map<String, Object> body = userBody("taken");
        body.put("userPrincipalName", upn("taken").toUpperCase());
        create(body).then().statusCode(400)
                .body("error.code", is("Request_BadRequest"))
                .body("error.message", is("Another object with the same value for property userPrincipalName "
                        + "already exists."))
                .body("error.details[0].code", is("ObjectConflict"))
                .body("error.details[0].target", is("userPrincipalName"));
    }

    @Test
    void getAnswersOneUserByIdOrUserPrincipalName() {
        String id = createdId("get");
        given().when().get("/v1.0/users/" + id).then().statusCode(200)
                .body("'@odata.context'", is("https://graph.microsoft.com/v1.0/$metadata#users/$entity"))
                .body("id", is(id))
                .body("userPrincipalName", is(upn("get")))
                .body("$", not(hasKey("accountEnabled")));
        given().when().get("/v1.0/users/" + upn("get").toUpperCase()).then().statusCode(200).body("id", is(id));
        String missing = UUID.randomUUID().toString();
        given().when().get("/v1.0/users/" + missing).then().statusCode(404)
                .body("error.code", is("Request_ResourceNotFound"));
    }

    @Test
    void selectAnswersTheNamedPropertiesAndNeverThePassword() {
        String id = createdId("select");
        given().queryParam("$select", "id,accountEnabled,passwordProfile,signInSessionsValidFromDateTime")
                .when().get("/v1.0/users/" + id).then().statusCode(200)
                .body("'@odata.context'", is("https://graph.microsoft.com/v1.0/$metadata#users("
                        + "id,accountEnabled,passwordProfile,signInSessionsValidFromDateTime)/$entity"))
                .body("keySet()", contains("@odata.context", "id", "accountEnabled", "passwordProfile",
                        "signInSessionsValidFromDateTime"))
                .body("accountEnabled", is(true))
                .body("passwordProfile", nullValue())
                .body("signInSessionsValidFromDateTime", nullValue());
    }

    @Test
    void aSeededUserWithoutAccountEnabledIsEnabled() {
        given().queryParam("$select", "accountEnabled")
                .when().get("/v1.0/users/" + EntraStore.DEV_USER_UPN).then().statusCode(200)
                .body("accountEnabled", is(true));
    }

    @Test
    void patchDisablesAndEnablesTheAccount() {
        String id = createdId("disable");
        patch(id, Map.of("accountEnabled", false)).then().statusCode(204).body(emptyString());
        given().queryParam("$select", "accountEnabled").when().get("/v1.0/users/" + id).then()
                .body("accountEnabled", is(false));
        patch(upn("disable"), Map.of("accountEnabled", true)).then().statusCode(204);
        given().queryParam("$select", "accountEnabled").when().get("/v1.0/users/" + id).then()
                .body("accountEnabled", is(true));
    }

    @Test
    void patchReplacesTheNamedPropertiesAndKeepsTheRest() {
        String id = createdId("keep");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("jobTitle", "Analyst");
        body.put("givenName", null);
        patch(id, body).then().statusCode(204);
        given().when().get("/v1.0/users/" + id).then().statusCode(200)
                .body("jobTitle", is("Analyst"))
                .body("givenName", nullValue())
                .body("displayName", is("Adele Vance"));
    }

    @Test
    void patchMovesTheUserPrincipalNameAndRefusesOneAnotherUserHas() {
        String id = createdId("rename");
        String other = createdId("other");
        patch(id, Map.of("userPrincipalName", upn("renamed"))).then().statusCode(204);
        given().when().get("/v1.0/users/" + upn("renamed")).then().statusCode(200).body("id", is(id));
        given().when().get("/v1.0/users/" + upn("rename")).then().statusCode(404);
        patch(other, Map.of("userPrincipalName", upn("renamed"))).then().statusCode(400)
                .body("error.details[0].code", is("ObjectConflict"));
        patch(id, Map.of("userPrincipalName", upn("renamed").toUpperCase())).then().statusCode(204);
    }

    @Test
    void patchRefusesInvalidValues() {
        String id = createdId("invalid");
        patch(id, Map.of("accountEnabled", "false")).then().statusCode(400)
                .body("error.message", is("Invalid value specified for property 'accountEnabled' of resource 'User'."));
        Map<String, Object> clear = new LinkedHashMap<>();
        clear.put("displayName", null);
        patch(id, clear).then().statusCode(400)
                .body("error.message", is("Invalid value specified for property 'displayName' of resource 'User'."));
        patch(id, Map.of("userPrincipalName", "no-domain")).then().statusCode(400)
                .body("error.message", is("Property userPrincipalName is invalid."));
        patch(id, Map.of("passwordProfile", Map.of("password", "weak"))).then().statusCode(400);
        patch(id, Map.of("passwordProfile", Map.of(GraphDirectoryStore.SECRET_HASH, Map.of()))).then().statusCode(400)
                .body("error.message", is("Invalid value specified for property 'passwordProfile' of resource 'User'."));
        given().contentType("application/json").body("[1]").when().patch("/v1.0/users/" + id).then().statusCode(400);
    }

    @Test
    void patchIgnoresReadOnlyProperties() {
        String id = createdId("readonly");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("id", UUID.randomUUID().toString());
        body.put("signInSessionsValidFromDateTime", "2000-01-01T00:00:00Z");
        body.put("jobTitle", "Analyst");
        patch(id, body).then().statusCode(204);
        given().queryParam("$select", "id,jobTitle,signInSessionsValidFromDateTime")
                .when().get("/v1.0/users/" + id).then().statusCode(200)
                .body("id", is(id))
                .body("jobTitle", is("Analyst"))
                .body("signInSessionsValidFromDateTime", nullValue());
    }

    @Test
    void patchResetsThePasswordAndKeepsTheProfileFlagsItDoesNotName() {
        String id = createdId("reset");
        Object before = store.get(TENANT, DirectoryEntitySet.USERS, id).orElseThrow()
                .props().path("passwordProfile").get(GraphDirectoryStore.SECRET_HASH);
        patch(id, Map.of("passwordProfile", Map.of("forceChangePasswordNextSignIn", true))).then().statusCode(204);
        DirectoryObject flagged = store.get(TENANT, DirectoryEntitySet.USERS, id).orElseThrow();
        assertEquals(before, flagged.props().path("passwordProfile").get(GraphDirectoryStore.SECRET_HASH));
        assertTrue(flagged.props().path("passwordProfile").path("forceChangePasswordNextSignIn").asBoolean());

        patch(id, Map.of("passwordProfile", Map.of("password", "An0ther-Passw0rd"))).then().statusCode(204);
        DirectoryObject reset = store.get(TENANT, DirectoryEntitySet.USERS, id).orElseThrow();
        assertFalse(before.equals(reset.props().path("passwordProfile").get(GraphDirectoryStore.SECRET_HASH)));
        assertTrue(reset.props().path("passwordProfile").path("forceChangePasswordNextSignIn").asBoolean());
        assertFalse(reset.props().toString().contains("An0ther-Passw0rd"));
    }

    @Test
    void patchOnAMissingUserIsNotFound() {
        patch(UUID.randomUUID().toString(), Map.of("accountEnabled", false)).then().statusCode(404)
                .body("error.code", is("Request_ResourceNotFound"));
    }

    @Test
    void revokeSignInSessionsAnswersTrueAndMovesTheValidFromTime() {
        String id = createdId("revoke");
        Instant before = Instant.now().minusSeconds(1);
        given().contentType("application/json").when().post("/v1.0/users/" + upn("revoke") + "/revokeSignInSessions")
                .then().statusCode(200)
                .body("'@odata.context'", is("https://graph.microsoft.com/v1.0/$metadata#Edm.Boolean"))
                .body("value", is(true));
        String validFrom = given().queryParam("$select", "signInSessionsValidFromDateTime")
                .when().get("/v1.0/users/" + id).then().statusCode(200)
                .extract().path("signInSessionsValidFromDateTime");
        assertTrue(validFrom.matches("\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z"), validFrom);
        assertFalse(Instant.parse(validFrom).isBefore(before.truncatedTo(ChronoUnit.SECONDS)));
    }

    @Test
    void revokeSignInSessionsOnAMissingUserIsNotFound() {
        given().when().post("/v1.0/users/" + UUID.randomUUID() + "/revokeSignInSessions").then().statusCode(404)
                .body("error.code", is("Request_ResourceNotFound"));
        given().when().get("/v1.0/users/" + EntraStore.DEV_USER_OBJECT_ID + "/revokeSignInSessions")
                .then().statusCode(405);
    }

    @Test
    void withoutUserCredentialValidationARevokedRefreshTokenIsStillRedeemed() {
        String id = createdId("permissive");
        String refresh = given().contentType("application/x-www-form-urlencoded")
                .formParam("client_id", EntraStore.DEV_CLIENT_ID).formParam("grant_type", "password")
                .formParam("username", upn("permissive")).formParam("password", PASSWORD)
                .formParam("scope", "openid offline_access api://resource/read")
                .when().post(TOKEN).then().statusCode(200).extract().path("refresh_token");
        given().when().post("/v1.0/users/" + id + "/revokeSignInSessions").then().statusCode(200);
        given().contentType("application/x-www-form-urlencoded")
                .formParam("client_id", EntraStore.DEV_CLIENT_ID).formParam("grant_type", "refresh_token")
                .formParam("refresh_token", refresh)
                .when().post(TOKEN).then().statusCode(200);
    }
}
