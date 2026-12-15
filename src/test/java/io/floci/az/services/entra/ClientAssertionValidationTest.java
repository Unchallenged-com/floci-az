package io.floci.az.services.entra;

import io.floci.az.testing.ClientCertificate;
import io.floci.az.testing.ClientCredentialValidationProfile;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.RestAssured;
import io.restassured.response.Response;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.*;

/**
 * A {@code client_assertion} signed with an application's certificate, as the token endpoint checks it under
 * validate-client-credentials: the certificate it names must be one of the application's, and a certificate removed
 * through Graph is refused at the next token request.
 */
@QuarkusTest
@TestProfile(ClientCredentialValidationProfile.class)
class ClientAssertionValidationTest {

    private static final String TENANT = "00000000-0000-0000-0000-000000000002";
    private static final String TOKEN = "/" + TENANT + "/oauth2/v2.0/token";
    private static final ClientCertificate CERTIFICATE = ClientCertificate.create("CN=assertion-client");
    private static final ClientCertificate OTHER = ClientCertificate.create("CN=other-client");

    private String id;
    private String appId;

    @BeforeEach
    void registerAnAppWithACertificate() {
        Response app = given().contentType("application/json").body(Map.of("displayName", "assertion-client",
                        "keyCredentials", List.of(Map.of("type", "AsymmetricX509Cert", "usage", "Verify",
                                "key", CERTIFICATE.key()))))
                .when().post("/v1.0/applications").then().statusCode(201).extract().response();
        id = app.path("id");
        appId = app.path("appId");
    }

    @AfterEach
    void removeIt() {
        given().when().delete("/v1.0/applications/" + id).then().statusCode(204);
    }

    private static String audience() {
        return RestAssured.baseURI + ":" + RestAssured.port + TOKEN;
    }

    private Response clientCredentials(String assertion) {
        return given().contentType("application/x-www-form-urlencoded")
                .formParam("grant_type", "client_credentials").formParam("client_id", appId)
                .formParam("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
                .formParam("client_assertion", assertion)
                .formParam("scope", "https://management.azure.com/.default").post(TOKEN);
    }

    private Map<String, Object> claims() {
        long now = Instant.now().getEpochSecond();
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("aud", audience());
        claims.put("iss", appId);
        claims.put("sub", appId);
        claims.put("jti", UUID.randomUUID().toString());
        claims.put("nbf", now);
        claims.put("exp", now + 600);
        return claims;
    }

    private static Map<String, Object> x5t(ClientCertificate certificate) {
        return ClientCertificate.header("RS256", "x5t", certificate.x5t());
    }

    @Test
    void anAssertionSignedWithTheApplicationsCertificateGetsAToken() {
        clientCredentials(CERTIFICATE.assertion(appId, audience())).then().statusCode(200)
                .body("access_token", not(emptyOrNullString()));
        clientCredentials(CERTIFICATE.sign(ClientCertificate.header("PS256", "x5t#S256", CERTIFICATE.x5tS256()),
                claims())).then().statusCode(200);
    }

    @Test
    void aRemovedCertificateIsRefusedAtTheNextTokenRequest() {
        String keyId = given().when().get("/v1.0/applications/" + id).then().extract().path("keyCredentials[0].keyId");
        clientCredentials(CERTIFICATE.assertion(appId, audience())).then().statusCode(200);

        given().contentType("application/json").body(Map.of("keyId", keyId, "proof", CERTIFICATE.proof(id)))
                .when().post("/v1.0/applications/" + id + "/removeKey").then().statusCode(204);

        clientCredentials(CERTIFICATE.assertion(appId, audience())).then().statusCode(401)
                .body("error", is("invalid_client"))
                .body("error_codes", contains(700027))
                .body("error_description", startsWith("AADSTS700027: The certificate with identifier used to sign "
                        + "the client assertion is not registered on application. [Reason - The key was not found., "
                        + "Thumbprint of key used by client: '" + CERTIFICATE.thumbprint() + "', Please visit"))
                .body("error_description", containsString("configured keys for app Id '" + appId + "'"));
    }

    @Test
    void anAssertionNamingNoCertificateIsRefusedAsAnUnknownKey() {
        clientCredentials(CERTIFICATE.sign(ClientCertificate.header("RS256", null, null), claims()))
                .then().statusCode(401).body("error_codes", contains(700027))
                .body("error_description", containsString("[Reason - The key was not found., Please visit"));
    }

    @Test
    void anAssertionSignedByAnotherKeyIsRefused() {
        clientCredentials(OTHER.sign(x5t(CERTIFICATE), claims())).then().statusCode(401)
                .body("error", is("invalid_client"))
                .body("error_codes", contains(700027))
                .body("error_description", startsWith("AADSTS700027: Client assertion failed signature validation."));
    }

    @Test
    void anAssertionForAnotherAudienceOrIssuerIsRefused() {
        Map<String, Object> claims = claims();
        claims.put("aud", "https://login.microsoftonline.com/" + UUID.randomUUID() + "/oauth2/v2.0/token");
        clientCredentials(CERTIFICATE.sign(x5t(CERTIFICATE), claims)).then().statusCode(401)
                .body("error_codes", contains(700027));
        claims = claims();
        claims.put("iss", UUID.randomUUID().toString());
        clientCredentials(CERTIFICATE.sign(x5t(CERTIFICATE), claims)).then().statusCode(401)
                .body("error_codes", contains(700027));
    }

    @Test
    void anExpiredAssertionIsAadsts700024() {
        Map<String, Object> claims = claims();
        long past = Instant.now().getEpochSecond() - 3600;
        claims.put("nbf", past - 600);
        claims.put("exp", past);
        clientCredentials(CERTIFICATE.sign(x5t(CERTIFICATE), claims)).then().statusCode(401)
                .body("error", is("invalid_client"))
                .body("error_codes", contains(700024))
                .body("error_description", matchesPattern("AADSTS700024: Client assertion is not within its valid "
                        + "time range\\. Current time: \\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\d\\.\\d{7}Z, assertion "
                        + "valid from " + Instant.ofEpochSecond(past - 600).toString().replace("Z", "")
                        + "\\.0000000Z, expiry time of assertion " + Instant.ofEpochSecond(past).toString().replace("Z", "")
                        + "\\.0000000Z\\. Review the documentation at "
                        + "https://learn\\.microsoft\\.com/entra/identity-platform/certificate-credentials \\.[\\s\\S]*"));
    }

    @Test
    void anAssertionWhoseSubjectIsNotItsIssuerIsAadsts50048() {
        Map<String, Object> claims = claims();
        claims.put("sub", UUID.randomUUID().toString());
        clientCredentials(CERTIFICATE.sign(x5t(CERTIFICATE), claims)).then().statusCode(401)
                .body("error_codes", contains(50048))
                .body("error_description", startsWith("AADSTS50048: Subject mismatches Issuer claim in the client "
                        + "assertion."));
    }

    @Test
    void anAssertionThatIsNotAJwtIsAadsts50027() {
        clientCredentials("not-a-jwt").then().statusCode(400)
                .body("error", is("invalid_request"))
                .body("error_codes", contains(50027))
                .body("error_description", startsWith("AADSTS50027: JWT token is invalid or malformed."));
    }
}
