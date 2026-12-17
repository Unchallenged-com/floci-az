package io.floci.az.services.appconfig;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.anEmptyMap;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.emptyOrNullString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasKey;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Soft delete, recovery and purge of App Configuration stores, and their global names: the exchanges Azure CLI 2.91
 * recorded for {@code az appconfig delete}, {@code show-deleted}, {@code list-deleted}, {@code recover} and
 * {@code purge} (2025-08-01-preview), and the .NET management SDK's recorded purge.
 */
@QuarkusTest
@DisplayName("Microsoft.AppConfiguration: deleted stores, recovery, purge and global store names")
class AppConfigDeletedStoresTest {

    private static final String SUB = "23120000-0000-4000-8000-000000000001";
    private static final String OTHER_SUB = "23120000-0000-4000-8000-000000000002";
    private static final String API = "?api-version=2025-08-01-preview";
    private static final String DATA_API = "?api-version=2024-09-01";

    @BeforeEach
    void reset() {
        given().post("/_floci/state/reset").then().statusCode(200);
    }

    private static String store(String sub, String rg, String name) {
        return "/subscriptions/" + sub + "/resourceGroups/" + rg + "/providers/Microsoft.AppConfiguration/"
                + "configurationStores/" + name;
    }

    private static String store(String name) {
        return store(SUB, "rg", name);
    }

    private static String deleted(String sub, String location, String name) {
        return "/subscriptions/" + sub + "/providers/Microsoft.AppConfiguration/locations/" + location
                + "/deletedConfigurationStores/" + name;
    }

    private static String deleted(String name) {
        return deleted(SUB, "eastus", name);
    }

    private static String deletedList(String sub) {
        return "/subscriptions/" + sub + "/providers/Microsoft.AppConfiguration/deletedConfigurationStores" + API;
    }

    /** The body {@code az appconfig create} sends with {@code --retention-days} and {@code --enable-purge-protection}. */
    private static String createBody(String sku, int retentionDays, boolean purgeProtection) {
        return "{\"location\": \"eastus\", \"sku\": {\"name\": \"" + sku + "\"}, \"tags\": {\"key\": \"value\"},"
                + " \"properties\": {\"softDeleteRetentionInDays\": " + retentionDays + ", \"createMode\": \"Default\","
                + " \"enablePurgeProtection\": " + purgeProtection + "}}";
    }

    /** The body {@code az appconfig recover} sends. */
    private static final String RECOVER_BODY =
            "{\"location\": \"eastus\", \"sku\": {\"name\": \"Standard\"}, \"properties\": {\"createMode\": \"Recover\"}}";

    private static Response put(String path, String body) {
        return given().contentType("application/json").body(body).put(path + API);
    }

    private static Response checkName(String sub, String name) {
        return given().contentType("application/json")
                .body("{\"name\": \"" + name + "\", \"type\": \"Microsoft.AppConfiguration/configurationStores\"}")
                .post("/subscriptions/" + sub + "/providers/Microsoft.AppConfiguration/checkNameAvailability" + API);
    }

    private static void setKeyValue(String account, String key, String value) {
        given().contentType("application/json").body("{\"value\":\"" + value + "\"}")
                .put("/" + account + "-appconfig/kv/" + key + DATA_API).then().statusCode(200);
    }

    @Test
    void deletingAStandardStoreKeepsItAsADeletedStoreForItsRetentionPeriod() {
        put(store("SoftDeleted"), createBody("Standard", 1, false)).then().statusCode(201);

        given().delete(store("SoftDeleted") + API).then().statusCode(200);

        given().get(store("SoftDeleted") + API).then().statusCode(404);
        Response deleted = given().get(deleted("SoftDeleted") + API);
        deleted.then().statusCode(200)
                .body("id", equalTo(deleted("SoftDeleted")))
                .body("name", equalTo("SoftDeleted"))
                .body("type", equalTo("Microsoft.AppConfiguration/deletedConfigurationStores"))
                .body("properties.configurationStoreId", equalTo(store("SoftDeleted")))
                .body("properties.location", equalTo("eastus"))
                .body("properties.tags.key", equalTo("value"))
                .body("properties.purgeProtectionEnabled", equalTo(false))
                .body("$", not(hasKey("store")));
        OffsetDateTime deletionDate = OffsetDateTime.parse(deleted.jsonPath().getString("properties.deletionDate"));
        OffsetDateTime purgeDate = OffsetDateTime.parse(deleted.jsonPath().getString("properties.scheduledPurgeDate"));
        assertEquals(deletionDate.plusDays(1), purgeDate);
        assertEquals(0, deletionDate.getNano());

        given().get(deletedList(SUB)).then().statusCode(200)
                .body("value.name", contains("SoftDeleted"))
                .body("value[0]", not(hasKey("store")));
        given().get(deletedList(OTHER_SUB)).then().statusCode(200).body("value", hasSize(0));
    }

    @Test
    void aDeletedStoreIsNotFoundAtAnotherLocationOrAfterItIsPurged() {
        put(store("purged-store"), createBody("Standard", 1, false)).then().statusCode(201);
        given().delete(store("purged-store") + API).then().statusCode(200);

        given().get(deleted(SUB, "westus", "purged-store") + API).then().statusCode(404)
                .body("error.code", equalTo("EntityNotFound"));

        given().post(deleted("purged-store") + "/purge" + API).then().statusCode(200)
                .body(emptyOrNullString());

        given().get(deleted("purged-store") + API).then().statusCode(404)
                .body("error.code", equalTo("EntityNotFound"))
                .body("error.message", equalTo("The resource with id 'purged-store' was not found."));
        given().post(deleted("purged-store") + "/purge" + API).then().statusCode(404)
                .body("error.code", equalTo("EntityNotFound"));
        given().get(deletedList(SUB)).then().statusCode(200).body("value", hasSize(0));
    }

    @Test
    void aFreeOrDeveloperStoreIsDeletedOutright() {
        for (String sku : List.of("Free", "Developer")) {
            String name = sku.toLowerCase() + "-store";
            put(store(name), createBody(sku, 1, false)).then().statusCode(201);
            setKeyValue(name, "k", "v");

            given().delete(store(name) + API).then().statusCode(200);

            given().get(deleted(name) + API).then().statusCode(404);
            put(store(OTHER_SUB, "rg", name), createBody(sku, 1, false)).then().statusCode(201);
            given().get("/" + name + "-appconfig/kv/k" + DATA_API).then().statusCode(404);
        }
        given().get(deletedList(SUB)).then().statusCode(200).body("value", hasSize(0));
    }

    @Test
    void recoveringADeletedStoreRestoresItsSettingsKeysAndKeyValues() {
        put(store("Recovered"), createBody("Standard", 1, false)).then().statusCode(201);
        Map<String, Object> created = given().get(store("Recovered") + API).then().statusCode(200)
                .extract().jsonPath().getMap("properties");
        List<Map<String, Object>> keys = given().post(store("Recovered") + "/listKeys" + API).then().statusCode(200)
                .extract().jsonPath().getList("value");
        setKeyValue("recovered", "color", "blue");

        given().delete(store("Recovered") + API).then().statusCode(200);
        given().get("/recovered-appconfig/kv/color" + DATA_API).then().statusCode(404);

        put(store("Recovered"), RECOVER_BODY).then().statusCode(201)
                .body("name", equalTo("Recovered"))
                .body("properties.provisioningState", equalTo("Succeeded"));

        given().get(store("Recovered") + API).then().statusCode(200)
                .body("properties.creationDate", equalTo(created.get("creationDate")))
                .body("properties.softDeleteRetentionInDays", equalTo(1))
                .body("properties.enablePurgeProtection", equalTo(false))
                .body("tags", anEmptyMap());
        assertEquals(keys, given().post(store("Recovered") + "/listKeys" + API).then().statusCode(200)
                .extract().jsonPath().getList("value"));
        given().get("/recovered-appconfig/kv/color" + DATA_API).then().statusCode(200)
                .body("value", equalTo("blue"));
        given().get(deleted("Recovered") + API).then().statusCode(404);
        given().get(deletedList(SUB)).then().statusCode(200).body("value", hasSize(0));
    }

    @Test
    void aDeletedStoresNameCannotBeTakenUntilItIsPurged() {
        put(store("held-name"), createBody("Standard", 1, false)).then().statusCode(201);
        setKeyValue("held-name", "k", "old");
        given().delete(store("held-name") + API).then().statusCode(200);

        put(store("held-name"), createBody("Standard", 1, false)).then().statusCode(409)
                .body("error.code", equalTo("Conflict"))
                .body("error.message", equalTo("The specified name is already in use."));
        put(store(SUB, "other-rg", "held-name"), RECOVER_BODY).then().statusCode(409);
        put(store(OTHER_SUB, "rg", "Held-Name"), createBody("Standard", 1, false)).then().statusCode(409)
                .body("error.code", equalTo("Conflict"));

        given().post(deleted("held-name") + "/purge" + API).then().statusCode(200);

        put(store(OTHER_SUB, "rg", "held-name"), createBody("Standard", 1, false)).then().statusCode(201);
        given().get("/held-name-appconfig/kv/k" + DATA_API).then().statusCode(404);
    }

    @Test
    void purgeProtectionRefusesThePurge() {
        put(store("protected-store"), createBody("Standard", 1, true)).then().statusCode(201);
        given().delete(store("protected-store") + API).then().statusCode(200);

        given().get(deleted("protected-store") + API).then().statusCode(200)
                .body("properties.purgeProtectionEnabled", equalTo(true));
        given().post(deleted("protected-store") + "/purge" + API).then().statusCode(409)
                .body("error.code", equalTo("Conflict"));
        given().get(deleted("protected-store") + API).then().statusCode(200);
    }

    @Test
    void aStoreNameBelongsToTheFirstStoreThatTakesIt() {
        put(store("global-name"), createBody("Standard", 7, false)).then().statusCode(201);

        put(store(OTHER_SUB, "rg", "GLOBAL-NAME"), createBody("Standard", 7, false)).then().statusCode(409)
                .body("error.code", equalTo("Conflict"))
                .body("error.message", equalTo("The specified name is already in use."));
        put(store(SUB, "other-rg", "global-name"), createBody("Standard", 7, false)).then().statusCode(409);
        given().get(store(OTHER_SUB, "rg", "global-name") + API).then().statusCode(404);

        put(store("global-name"), createBody("Standard", 7, false)).then().statusCode(200);
    }

    @Test
    void checkNameAvailabilityAnswersWhetherAStoreOrADeletedStoreHoldsTheName() {
        checkName(OTHER_SUB, "checked-name").then().statusCode(200)
                .body("nameAvailable", equalTo(true))
                .body("message", equalTo("The specified name is available."))
                .body("reason", nullValue());

        put(store("checked-name"), createBody("Standard", 1, false)).then().statusCode(201);
        checkName(OTHER_SUB, "Checked-Name").then().statusCode(200)
                .body("nameAvailable", equalTo(false))
                .body("reason", equalTo("AlreadyExists"))
                .body("message", equalTo("The specified name is already in use."));

        given().delete(store("checked-name") + API).then().statusCode(200);
        checkName(OTHER_SUB, "checked-name").then().statusCode(200).body("nameAvailable", equalTo(false));
        given().contentType("application/json")
                .body("{\"name\": \"checked-name\", \"type\": \"Microsoft.AppConfiguration/configurationStores\"}")
                .post("/subscriptions/" + OTHER_SUB
                        + "/providers/Microsoft.AppConfiguration/locations/westus/checkNameAvailability" + API)
                .then().statusCode(200)
                .body("nameAvailable", equalTo(false))
                .body("reason", equalTo("AlreadyExists"));

        given().post(deleted("checked-name") + "/purge" + API).then().statusCode(200);
        checkName(OTHER_SUB, "checked-name").then().statusCode(200).body("nameAvailable", equalTo(true));
    }
}
