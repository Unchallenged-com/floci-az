package io.floci.az.services.blob;

import io.floci.az.core.auth.StorageAuthFailure;
import jakarta.ws.rs.core.Response;

import java.util.Map;
import java.util.Optional;

/**
 * A container's public access level and the anonymous requests it lets through, as Set Container ACL lists them: with
 * {@code blob}, Get Blob, Get Blob Properties, Get Blob Metadata, Get Block List "for the committed block list only"
 * and Get Page Ranges; with {@code container}, those and Get Container Properties, Get Container Metadata and List
 * Blobs. Nothing else is ever served anonymously; in particular, clients "can't enumerate containers within the
 * storage account".
 */
final class BlobPublicAccess {

    static final String CONTAINER = "container";
    static final String BLOB = "blob";

    /** "The bearer challenge is supported with service versions 2019-12-12 and newer." */
    private static final String BEARER_CHALLENGE_VERSION = "2019-12-12";
    private static final String NOT_PERMITTED = "Public access is not permitted on this storage account.";

    private BlobPublicAccess() {
    }

    /** Whether {@code value} is a level {@code x-ms-blob-public-access} accepts. */
    static boolean isLevel(String value) {
        return CONTAINER.equals(value) || BLOB.equals(value);
    }

    /** The ARM {@code publicAccess} of a level: {@code Container}, {@code Blob} or {@code None}. */
    static String armName(String level) {
        if (CONTAINER.equals(level)) {
            return "Container";
        }
        return BLOB.equals(level) ? "Blob" : "None";
    }

    /** The level of an ARM {@code publicAccess}, case ignored; empty for {@code None} and for any other value. */
    static Optional<String> fromArmName(String value) {
        if ("Container".equalsIgnoreCase(value)) {
            return Optional.of(CONTAINER);
        }
        return "Blob".equalsIgnoreCase(value) ? Optional.of(BLOB) : Optional.empty();
    }

    /**
     * Whether a container at {@code level} (null: private) lets an anonymous request read what it addresses.
     *
     * @param container the request's container, null for a request to the account
     * @param blob      whether the request addresses a blob rather than the container
     */
    static boolean allows(String level, String method, Map<String, String> query, String container, boolean blob) {
        if (level == null || container == null) {
            return false;
        }
        boolean get = "GET".equalsIgnoreCase(method);
        boolean read = get || "HEAD".equalsIgnoreCase(method);
        String comp = query.get("comp");
        if (blob) {
            return read && (comp == null || "metadata".equals(comp))
                    || get && "blocklist".equals(comp)
                            && "committed".equals(query.getOrDefault("blocklisttype", "committed"))
                    || get && "pagelist".equals(comp);
        }
        return CONTAINER.equals(level) && "container".equals(query.get("restype"))
                && (read && (comp == null || "metadata".equals(comp)) || get && "list".equals(comp));
    }

    /**
     * Azure's answer to an anonymous request it does not serve. "If the anonymous request was made with a service
     * version that supports the bearer challenge, then the service returns error code 401 (Unauthorized)", except that
     * "After you disallow anonymous access for a storage account, clients that use the anonymous bearer challenge find
     * that Azure Storage returns a 403 error (Forbidden) rather than a 401 error (Unauthorized). Make all containers
     * private to mitigate this issue." Before that version, the service answers "409 (Conflict)" when anonymous access
     * is disallowed for the account, "404 (Not Found)" when it is allowed. An anonymous request names no version unless
     * it sends one, and is then processed with "the earliest possible version".
     *
     * @param containerPublic whether the request's container has a public access level
     */
    static Response refusal(String version, boolean accountAllows, boolean containerPublic, String authorizationUri) {
        if (version != null && version.compareTo(BEARER_CHALLENGE_VERSION) >= 0) {
            if (!accountAllows && containerPublic) {
                return notPermitted(Response.Status.FORBIDDEN.getStatusCode()).xml();
            }
            Response challenge = new StorageAuthFailure(Response.Status.UNAUTHORIZED.getStatusCode(),
                    "NoAuthenticationInformation", "Server failed to authenticate the request. Please refer to the "
                    + "information in the www-authenticate header.", Optional.empty()).xml();
            return Response.fromResponse(challenge)
                    .header("WWW-Authenticate", "Bearer authorization_uri=" + authorizationUri
                            + " resource_id=https://storage.azure.com")
                    .build();
        }
        if (!accountAllows) {
            return notPermitted(Response.Status.CONFLICT.getStatusCode()).xml();
        }
        return new StorageAuthFailure(Response.Status.NOT_FOUND.getStatusCode(), "ResourceNotFound",
                "The specified resource does not exist.", Optional.empty()).xml();
    }

    /**
     * Setting a public access level in an account that disallows it: "Azure Storage returns an error indicating that
     * anonymous access isn't permitted on the storage account", {@code PublicAccessNotPermitted}.
     */
    static Response settingNotPermitted() {
        return notPermitted(Response.Status.CONFLICT.getStatusCode()).xml();
    }

    private static StorageAuthFailure notPermitted(int status) {
        return new StorageAuthFailure(status, "PublicAccessNotPermitted", NOT_PERMITTED, Optional.empty());
    }
}
