package io.floci.az.services.appconfig;

import io.floci.az.services.entra.EntraStore;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.restassured.RestAssured;
import io.restassured.specification.RequestSpecification;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;

/**
 * {@code parity-overrides.strict-app-config-keys}: the App Configuration data plane serves a request only when one of
 * the store's access keys signed it with the HMAC-SHA256 scheme, a read-only key for a read only, or when it carries
 * a token this emulator's Entra issued for App Configuration and the store's tenant. The requests are signed as
 * Learn's "Azure App Configuration REST API - HMAC authentication" signs them.
 */
@QuarkusTest
@TestProfile(AppConfigStrictKeysTest.Profile.class)
@DisplayName("App Configuration: parity-overrides.strict-app-config-keys checks the data plane's caller")
class AppConfigStrictKeysTest {

    public static class Profile implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of("floci-az.parity-overrides.strict-app-config-keys", "true",
                    "floci-az.tenants[0].id", OTHER_TENANT,
                    "floci-az.tenants[0].display-name", "Other tenant",
                    "floci-az.tenants[0].default-domain", "other.example");
        }
    }

    private static final String SUB = "22640000-0000-4000-8000-000000000002";
    private static final String TENANT = "00000000-0000-0000-0000-000000000002";
    private static final String OTHER_TENANT = "22640000-7777-0000-0000-000000000000";
    private static final String ARM_API = "?api-version=2025-08-01-preview";
    private static final String KV_QUERY = "?api-version=2024-09-01";
    private static final String CHALLENGE = "HMAC-SHA256, Bearer";

    @BeforeEach
    void reset() {
        given().post("/_floci/state/reset").then().statusCode(200);
    }

    private static String store(String name) {
        return "/subscriptions/" + SUB + "/resourceGroups/rg/providers/Microsoft.AppConfiguration/configurationStores/"
                + name;
    }

    /** Creates the store and answers its keys, Primary, Secondary, Primary Read Only, Secondary Read Only. */
    private static List<Map<String, Object>> createStore(String name) {
        given().contentType("application/json").body("{\"location\": \"eastus\", \"sku\": {\"name\": \"standard\"}}")
                .put(store(name) + ARM_API).then().statusCode(201);
        return given().post(store(name) + "/listKeys" + ARM_API).then().statusCode(200)
                .extract().jsonPath().getList("value");
    }

    private static String now() {
        return DateTimeFormatter.RFC_1123_DATE_TIME.format(ZonedDateTime.now(ZoneOffset.UTC));
    }

    private static String sha256(String body) throws Exception {
        return Base64.getEncoder().encodeToString(
                MessageDigest.getInstance("SHA-256").digest(body.getBytes(StandardCharsets.UTF_8)));
    }

    /** Learn's signing: HMAC-SHA256 of {@code VERB\npath_and_query\nx-ms-date;host;x-ms-content-sha256}. */
    private static RequestSpecification signed(Map<String, Object> key, String method, String pathAndQuery,
                                               String body, String date) throws Exception {
        String host = "localhost:" + RestAssured.port;
        String hash = sha256(body);
        String toSign = method + "\n" + pathAndQuery + "\n" + date + ";" + host + ";" + hash;
        String signature = hmac(key, toSign);
        return given().header("x-ms-date", date).header("x-ms-content-sha256", hash)
                .header("Authorization", "HMAC-SHA256 Credential=" + key.get("id")
                        + "&SignedHeaders=x-ms-date;host;x-ms-content-sha256&Signature=" + signature);
    }

    private static String hmac(Map<String, Object> key, String toSign) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(Base64.getDecoder().decode(String.valueOf(key.get("value"))), "HmacSHA256"));
        return Base64.getEncoder().encodeToString(mac.doFinal(toSign.getBytes(StandardCharsets.UTF_8)));
    }

    private static RequestSpecification signed(Map<String, Object> key, String method, String pathAndQuery,
                                               String body) throws Exception {
        return signed(key, method, pathAndQuery, body, now());
    }

    private static String token(String tenant, String audience) {
        return given().formParam("grant_type", "client_credentials")
                .formParam("client_id", EntraStore.DEV_CLIENT_ID)
                .formParam("client_secret", EntraStore.DEV_CLIENT_SECRET)
                .formParam("scope", audience + "/.default")
                .when().post("/" + tenant + "/oauth2/v2.0/token")
                .then().statusCode(200).extract().path("access_token");
    }

    private static String invalidToken(String description) {
        return "HMAC-SHA256 error=\"invalid_token\" error_description=\"" + description + "\", Bearer";
    }

    @Test
    void eachKeySignsAReadAndOnlyTheReadWriteKeysSignAWrite() throws Exception {
        List<Map<String, Object>> keys = createStore("strict-store");
        String path = "/strict-store-appconfig/kv/color" + KV_QUERY;
        String body = "{\"value\":\"blue\"}";

        signed(keys.get(0), "PUT", path, body).contentType("application/json").body(body).put(path)
                .then().statusCode(200);
        signed(keys.get(1), "PUT", path, body).contentType("application/json").body(body).put(path)
                .then().statusCode(200);
        for (Map<String, Object> key : keys) {
            signed(key, "GET", path, "").get(path).then().statusCode(200).body("value", equalTo("blue"));
        }
        signed(keys.get(2), "PUT", path, body).contentType("application/json").body(body).put(path)
                .then().statusCode(403);
        signed(keys.get(3), "DELETE", path, "").delete(path).then().statusCode(403);
    }

    @Test
    void aRequestWithoutAnHmacOrBearerAuthorizationIsChallenged() {
        createStore("plain-store");
        given().get("/plain-store-appconfig/kv" + KV_QUERY).then().statusCode(401)
                .header("WWW-Authenticate", equalTo(CHALLENGE));
        given().header("Authorization", "Basic dXNlcjpwYXNz").get("/plain-store-appconfig/kv" + KV_QUERY)
                .then().statusCode(401).header("WWW-Authenticate", equalTo(CHALLENGE));
    }

    @Test
    void aSignatureWithAnotherSecretIsInvalidSignature() throws Exception {
        List<Map<String, Object>> keys = createStore("sig-store");
        Map<String, Object> forged = Map.of("id", keys.get(0).get("id"),
                "value", Base64.getEncoder().encodeToString(new byte[32]));
        String path = "/sig-store-appconfig/kv" + KV_QUERY;
        signed(forged, "GET", path, "").get(path).then().statusCode(401)
                .header("WWW-Authenticate", equalTo(invalidToken("Invalid Signature")));
    }

    @Test
    void aKeyOfAnotherStoreOrOfNoStoreIsInvalidCredential() throws Exception {
        List<Map<String, Object>> mine = createStore("mine-store");
        createStore("other-store");
        signed(mine.get(0), "GET", "/other-store-appconfig/kv" + KV_QUERY, "").get("/other-store-appconfig/kv" + KV_QUERY)
                .then().statusCode(401).header("WWW-Authenticate", equalTo(invalidToken("Invalid Credential")));
        signed(mine.get(0), "GET", "/no-such-store-appconfig/kv" + KV_QUERY, "")
                .get("/no-such-store-appconfig/kv" + KV_QUERY)
                .then().statusCode(401).header("WWW-Authenticate", equalTo(invalidToken("Invalid Credential")));
    }

    @Test
    void aRegeneratedKeyNoLongerSigns() throws Exception {
        List<Map<String, Object>> keys = createStore("rotate-store");
        String path = "/rotate-store-appconfig/kv" + KV_QUERY;
        signed(keys.get(1), "GET", path, "").get(path).then().statusCode(200);

        given().contentType("application/json").body("{\"id\": \"" + keys.get(1).get("id") + "\"}")
                .post(store("rotate-store") + "/regenerateKey" + ARM_API).then().statusCode(200);

        signed(keys.get(1), "GET", path, "").get(path).then().statusCode(401)
                .header("WWW-Authenticate", equalTo(invalidToken("Invalid Signature")));
        signed(keys.get(0), "GET", path, "").get(path).then().statusCode(200);
    }

    @Test
    void disablingLocalAuthenticationRefusesEveryKey() throws Exception {
        List<Map<String, Object>> keys = createStore("local-store");
        given().contentType("application/json").body("{\"properties\": {\"disableLocalAuth\": true}}")
                .patch(store("local-store") + ARM_API).then().statusCode(200);
        String path = "/local-store-appconfig/kv" + KV_QUERY;
        signed(keys.get(0), "GET", path, "").get(path).then().statusCode(401)
                .header("WWW-Authenticate", equalTo(invalidToken("Invalid Credential")));
    }

    /**
     * The request azure-data-appconfiguration 1.10 sends: it signs {@code Host;Date;x-ms-content-sha256}, sets
     * {@code Host} to the endpoint's host without its port, and dates the request with {@code Date}.
     */
    @Test
    void theJavaSdksRequestShapeIsServed() throws Exception {
        List<Map<String, Object>> keys = createStore("java-shape");
        String path = "/java-shape-appconfig/kv" + KV_QUERY;
        String date = now();
        String hash = sha256("");
        String toSign = "GET\n" + path + "\nlocalhost;" + date + ";" + hash;
        given().header("Host", "localhost").header("Date", date).header("x-ms-content-sha256", hash)
                .header("Authorization", "HMAC-SHA256 Credential=" + keys.get(0).get("id")
                        + "&SignedHeaders=Host;Date;x-ms-content-sha256&Signature=" + hmac(keys.get(0), toSign))
                .get(path).then().statusCode(200);
    }

    /**
     * The request azure-appconfiguration 1.10 (Python) sends: it signs {@code x-ms-date;host;x-ms-content-sha256}
     * with the URL's host and port, dates the request {@code %b, %d %Y %H:%M:%S.%f GMT} rather than RFC 1123, and signs
     * the path relative to the store's endpoint, here without {@code /{store}-appconfig}.
     */
    @Test
    void thePythonSdksRequestShapeIsServed() throws Exception {
        List<Map<String, Object>> keys = createStore("python-shape");
        String path = "/python-shape-appconfig/kv" + KV_QUERY;
        DateTimeFormatter python = DateTimeFormatter.ofPattern("MMM, dd yyyy HH:mm:ss.SSSSSS", Locale.US);
        pythonSigned(keys.get(0), "/kv" + KV_QUERY, python.format(ZonedDateTime.now(ZoneOffset.UTC)) + " GMT")
                .get(path).then().statusCode(200);
        pythonSigned(keys.get(0), "/kv" + KV_QUERY,
                python.format(ZonedDateTime.now(ZoneOffset.UTC).minusMinutes(16)) + " GMT")
                .get(path).then().statusCode(401)
                .header("WWW-Authenticate", equalTo(invalidToken("The access token has expired")));
    }

    private static RequestSpecification pythonSigned(Map<String, Object> key, String signedPath, String date)
            throws Exception {
        String hash = sha256("");
        String toSign = "GET\n" + signedPath + "\n" + date + ";localhost:" + RestAssured.port + ";" + hash;
        return given().header("x-ms-date", date).header("x-ms-content-sha256", hash)
                .header("Authorization", "HMAC-SHA256 Credential=" + key.get("id")
                        + "&SignedHeaders=x-ms-date;host;x-ms-content-sha256&Signature=" + hmac(key, toSign));
    }

    @Test
    void aRequestDatedMoreThanFifteenMinutesAwayHasAnExpiredToken() throws Exception {
        List<Map<String, Object>> keys = createStore("date-store");
        String path = "/date-store-appconfig/kv" + KV_QUERY;
        String old = DateTimeFormatter.RFC_1123_DATE_TIME.format(ZonedDateTime.now(ZoneOffset.UTC).minusMinutes(16));
        signed(keys.get(0), "GET", path, "", old).get(path).then().statusCode(401)
                .header("WWW-Authenticate", equalTo(invalidToken("The access token has expired")));
        signed(keys.get(0), "GET", path, "", "yesterday").get(path).then().statusCode(401)
                .header("WWW-Authenticate", equalTo(invalidToken("Invalid access token date")));
    }

    @Test
    void anAuthorizationMissingAParameterOrASignedHeaderIsRefused() {
        createStore("param-store");
        String path = "/param-store-appconfig/kv" + KV_QUERY;
        given().header("x-ms-date", now()).header("Authorization", "HMAC-SHA256 Credential=ABC&SignedHeaders=x-ms-date")
                .get(path).then().statusCode(401)
                .header("WWW-Authenticate", equalTo(invalidToken("Signature is required")));
        given().header("x-ms-date", now()).header("Authorization",
                        "HMAC-SHA256 Credential=ABC&SignedHeaders=x-ms-date;host&Signature=c2ln")
                .get(path).then().statusCode(401)
                .header("WWW-Authenticate", equalTo(invalidToken("x-ms-content-sha256 is required as a signed header")));
        given().header("x-ms-date", now()).header("Authorization",
                        "HMAC-SHA256 Credential=ABC&SignedHeaders=x-ms-date;host;x-ms-content-sha256&Signature=c2ln")
                .get(path).then().statusCode(401)
                .header("WWW-Authenticate",
                        equalTo(invalidToken("Signed request header 'x-ms-content-sha256' is not provided")));
    }

    @Test
    void anEntraTokenForAppConfigurationOfTheStoresTenantIsServed() {
        createStore("token-store");
        String path = "/token-store-appconfig/kv" + KV_QUERY;
        given().auth().oauth2(token(TENANT, "https://appconfig.azure.com")).get(path).then().statusCode(200);
        given().auth().oauth2(token(TENANT, "https://azconfig.io")).get(path).then().statusCode(200);
    }

    @Test
    void anEntraTokenForAnotherAudienceOrNotTheEmulatorsFailsValidation() {
        createStore("aud-store");
        String path = "/aud-store-appconfig/kv" + KV_QUERY;
        String failed = "HMAC-SHA256, Bearer error=\"invalid_token\", "
                + "error_description=\"Authorization token failed validation\"";
        given().auth().oauth2(token(TENANT, "https://management.azure.com")).get(path).then().statusCode(401)
                .header("WWW-Authenticate", equalTo(failed));
        given().header("Authorization", "Bearer not.a.token").get(path).then().statusCode(401)
                .header("WWW-Authenticate", equalTo(failed));
    }

    @Test
    void anEntraTokenOfAnotherTenantIsFromTheWrongIssuer() {
        createStore("tenant-store");
        given().auth().oauth2(token(OTHER_TENANT, "https://appconfig.azure.com"))
                .get("/tenant-store-appconfig/kv" + KV_QUERY).then().statusCode(401)
                .header("WWW-Authenticate", equalTo("HMAC-SHA256, Bearer error=\"invalid_token\", "
                        + "error_description=\"The access token is from the wrong issuer. It must match the AD tenant "
                        + "associated with the subscription to which the configuration store belongs. If you just "
                        + "transferred your subscription and see this error message, please try back later.\""));
    }

    /**
     * A store's endpoint is its name as a host name, which DNS compares case-insensitively, so a path naming the store
     * with uppercase letters is checked against that store's keys and tenant.
     */
    @Test
    void aStoreNamedWithUppercaseLettersIsCheckedAsThatStore() throws Exception {
        List<Map<String, Object>> keys = createStore("case-store");
        String path = "/Case-Store-appconfig/kv" + KV_QUERY;
        signed(keys.get(0), "GET", path, "").get(path).then().statusCode(200);
        given().auth().oauth2(token(OTHER_TENANT, "https://appconfig.azure.com")).get(path).then().statusCode(401)
                .header("WWW-Authenticate", equalTo("HMAC-SHA256, Bearer error=\"invalid_token\", "
                        + "error_description=\"The access token is from the wrong issuer. It must match the AD tenant "
                        + "associated with the subscription to which the configuration store belongs. If you just "
                        + "transferred your subscription and see this error message, please try back later.\""));
    }

    @Test
    void aRefusedWriteStoresNothing() throws Exception {
        List<Map<String, Object>> keys = createStore("refused-store");
        String path = "/refused-store-appconfig/kv/leak" + KV_QUERY;
        given().contentType("application/json").body("{\"value\":\"x\"}").put(path).then().statusCode(401);
        signed(keys.get(0), "GET", path, "").get(path).then().statusCode(404);
    }
}
