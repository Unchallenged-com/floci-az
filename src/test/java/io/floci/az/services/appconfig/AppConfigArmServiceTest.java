package io.floci.az.services.appconfig;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.path.json.JsonPath;
import io.restassured.response.Response;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.emptyOrNullString;
import static org.hamcrest.Matchers.endsWith;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The {@code Microsoft.AppConfiguration} management plane: configuration stores and their access keys, at the
 * api-version Azure CLI 2.85 sends (2025-08-01-preview). The bodies follow the CLI's recorded exchanges with Azure.
 */
@QuarkusTest
@DisplayName("Microsoft.AppConfiguration: configuration stores and access keys")
class AppConfigArmServiceTest {

    private static final String SUB = "22640000-0000-4000-8000-000000000001";
    private static final String API = "?api-version=2025-08-01-preview";
    private static final String STORE_BODY = "{\"location\": \"eastus\", \"sku\": {\"name\": \"Standard\"},"
            + " \"tags\": {\"env\": \"test\"}, \"properties\": {\"softDeleteRetentionInDays\": 1}}";

    @BeforeEach
    void reset() {
        given().post("/_floci/state/reset").then().statusCode(200);
    }

    private static String stores(String rg) {
        return "/subscriptions/" + SUB + "/resourceGroups/" + rg + "/providers/Microsoft.AppConfiguration/"
                + "configurationStores";
    }

    private static String store(String name) {
        return stores("rg") + "/" + name;
    }

    private static Response put(String path, String body) {
        return given().contentType("application/json").body(body).put(path + API);
    }

    private static List<Map<String, Object>> listKeys(String name) {
        return given().post(store(name) + "/listKeys" + API).then().statusCode(200)
                .extract().jsonPath().getList("value");
    }

    @Test
    void creatingAStoreAnswersItProvisionedWithItsDataPlaneEndpoint() {
        put(store("CredentialTest"), STORE_BODY).then().statusCode(201)
                .body("id", equalTo(store("CredentialTest")))
                .body("name", equalTo("CredentialTest"))
                .body("type", equalTo("Microsoft.AppConfiguration/configurationStores"))
                .body("location", equalTo("eastus"))
                .body("sku.name", equalTo("standard"))
                .body("tags.env", equalTo("test"))
                .body("properties.provisioningState", equalTo("Succeeded"))
                .body("properties.endpoint", endsWith("/credentialtest-appconfig"))
                .body("properties.disableLocalAuth", equalTo(false))
                .body("properties.softDeleteRetentionInDays", equalTo(1))
                .body("properties.creationDate", notNullValue());

        given().get(store("CredentialTest") + API).then().statusCode(200)
                .body("name", equalTo("CredentialTest"));
        put(store("CredentialTest"), STORE_BODY).then().statusCode(200);
        given().get(stores("rg") + API).then().statusCode(200)
                .body("value.name", hasItem("CredentialTest"));
        given().get("/subscriptions/" + SUB + "/providers/Microsoft.AppConfiguration/configurationStores" + API)
                .then().statusCode(200).body("value.name", hasItem("CredentialTest"));
    }

    @Test
    void aProvisionedStoresIdNamesItLowercaseAndItsNameKeepsItsCase() {
        put(store("MixedCase-Store"), STORE_BODY).then().statusCode(201)
                .body("id", equalTo(store("MixedCase-Store")))
                .body("name", equalTo("MixedCase-Store"));

        given().get(store("MixedCase-Store") + API).then().statusCode(200)
                .body("id", equalTo(store("mixedcase-store")))
                .body("name", equalTo("MixedCase-Store"));
        given().get(stores("rg") + API).then().statusCode(200)
                .body("value.id", hasItem(store("mixedcase-store")));
        given().contentType("application/json").body("{\"tags\": {\"env\": \"prod\"}}")
                .patch(store("MIXEDCASE-STORE") + API).then().statusCode(200)
                .body("id", equalTo(store("mixedcase-store")))
                .body("name", equalTo("MixedCase-Store"));
        put(store("MixedCase-Store"), STORE_BODY).then().statusCode(200)
                .body("id", equalTo(store("mixedcase-store")));
    }

    @Test
    void aStoreHasTwoReadWriteAndTwoReadOnlyKeysWithTheirConnectionStrings() {
        put(store("keys-store"), STORE_BODY).then().statusCode(201);

        JsonPath keys = given().post(store("keys-store") + "/listKeys" + API).then().statusCode(200)
                .body("value", hasSize(4))
                .body("value.name", equalTo(List.of("Primary", "Secondary", "Primary Read Only",
                        "Secondary Read Only")))
                .body("value.readOnly", equalTo(List.of(false, false, true, true)))
                .extract().jsonPath();
        Set<String> values = new HashSet<>(keys.getList("value.value", String.class));
        Set<String> ids = new HashSet<>(keys.getList("value.id", String.class));
        assertEquals(4, values.size());
        assertEquals(4, ids.size());
        for (int i = 0; i < 4; i++) {
            String value = keys.getString("value[" + i + "].value");
            assertTrue(Base64.getDecoder().decode(value).length > 0);
            assertTrue(keys.getString("value[" + i + "].connectionString").matches(
                    "Endpoint=.*/keys-store-appconfig;Id=" + java.util.regex.Pattern.quote(
                            keys.getString("value[" + i + "].id")) + ";Secret="
                            + java.util.regex.Pattern.quote(value)));
            assertTrue(keys.getString("value[" + i + "].lastModified") != null);
        }
        given().post(store("missing-store") + "/listKeys" + API).then().statusCode(404)
                .body("error.code", equalTo("ResourceNotFound"));
    }

    @Test
    void regeneratingAKeyReplacesItsValueAndAnswersIt() {
        put(store("rotate-store"), STORE_BODY).then().statusCode(201);
        List<Map<String, Object>> before = listKeys("rotate-store");
        String secondaryId = String.valueOf(before.get(1).get("id"));

        given().contentType("application/json").body("{\"id\": \"" + secondaryId + "\"}")
                .post(store("rotate-store") + "/regenerateKey" + API).then().statusCode(200)
                .body("id", equalTo(secondaryId))
                .body("name", equalTo("Secondary"))
                .body("readOnly", equalTo(false))
                .body("value", not(equalTo(before.get(1).get("value"))));

        List<Map<String, Object>> after = listKeys("rotate-store");
        assertEquals(before.get(0), after.get(0));
        assertNotEquals(before.get(1).get("value"), after.get(1).get("value"));
        assertEquals(before.get(2), after.get(2));
        assertEquals(before.get(3), after.get(3));

        given().contentType("application/json").body("{\"id\": \"not-a-key\"}")
                .post(store("rotate-store") + "/regenerateKey" + API).then().statusCode(400);
    }

    @Test
    void disablingLocalAuthenticationDeletesTheKeysAndEnablingItAgainMakesNewOnes() {
        put(store("local-auth"), STORE_BODY).then().statusCode(201);
        List<Map<String, Object>> first = listKeys("local-auth");

        given().contentType("application/json").body("{\"properties\": {\"disableLocalAuth\": true}}")
                .patch(store("local-auth") + API).then().statusCode(200)
                .body("properties.disableLocalAuth", equalTo(true));
        given().post(store("local-auth") + "/listKeys" + API).then().statusCode(200).body("value", hasSize(0));

        given().contentType("application/json").body("{\"properties\": {\"disableLocalAuth\": false}}")
                .patch(store("local-auth") + API).then().statusCode(200);
        List<Map<String, Object>> again = listKeys("local-auth");
        assertEquals(4, again.size());
        for (int i = 0; i < 4; i++) {
            assertNotEquals(first.get(i).get("value"), again.get(i).get("value"));
        }
    }

    /** The path and query of a polling URL, which names the emulator's own host. */
    private static String pathOf(String url) {
        URI uri = URI.create(url);
        return uri.getRawPath() + "?" + uri.getRawQuery();
    }

    @Test
    void deletingAStoreIsALongRunningOperationThatHasAlreadySucceeded() {
        put(store("lro-store"), STORE_BODY).then().statusCode(201);

        Response accepted = given().delete(store("lro-store") + API);
        accepted.then().statusCode(202)
                .body(emptyOrNullString())
                .header("Retry-After", nullValue());
        String status = accepted.header("Azure-AsyncOperation");
        String result = accepted.header("Location");
        String operations = "/subscriptions/" + SUB + "/providers/Microsoft.AppConfiguration/locations/eastus/";
        assertTrue(pathOf(status).matches(java.util.regex.Pattern.quote(operations + "operationsStatus/")
                + "Y29uZmlndXJhdGlvblN0b3Jlcw\\.[A-Za-z0-9_-]{43}\\?api-version=2025-08-01-preview"), status);
        String token = pathOf(status).substring(pathOf(status).lastIndexOf('/') + 1, pathOf(status).indexOf('?'));
        assertEquals(operations + "operationResults/" + token + API, pathOf(result));

        String operation = token.substring(token.indexOf('.') + 1);
        given().get(pathOf(status)).then().statusCode(200)
                .header("Azure-AsyncOperation", equalTo(status))
                .body("id", equalTo(operations + "operationsStatus/" + operation))
                .body("name", equalTo(operation))
                .body("status", equalTo("Succeeded"))
                .body("error", nullValue());
        given().get(pathOf(result)).then().statusCode(200).body(emptyOrNullString());
        given().get(store("lro-store") + API).then().statusCode(404);

        given().get(operations + "operationsStatus/Y29uZmlndXJhdGlvblN0b3Jlcw.unknown" + API).then().statusCode(404);
        given().get("/subscriptions/22640000-0000-4000-8000-000000000009/providers/Microsoft.AppConfiguration/"
                + "locations/eastus/operationsStatus/" + token + API).then().statusCode(404);
    }

    @Test
    void deletingAStoreRemovesItsKeyValues() {
        put(store("gone-store"), STORE_BODY).then().statusCode(201);
        given().contentType("application/json").body("{\"value\":\"v\"}")
                .put("/gone-store-appconfig/kv/k?api-version=2024-09-01").then().statusCode(200);

        given().delete(store("gone-store") + API).then().statusCode(202);
        given().get(store("gone-store") + API).then().statusCode(404);
        given().delete(store("gone-store") + API).then().statusCode(204);
        given().get("/gone-store-appconfig/kv/k?api-version=2024-09-01").then().statusCode(404);
    }

    @Test
    void aStoreAppearsInItsResourceGroupsResources() {
        put(store("indexed-store"), STORE_BODY).then().statusCode(201);

        given().get("/subscriptions/" + SUB + "/resourceGroups/rg/resources?api-version=2021-04-01").then()
                .statusCode(200)
                .body("value.type", hasItem("Microsoft.AppConfiguration/configurationStores"));
    }
}
