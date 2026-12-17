package io.floci.az.services.blob;

import io.floci.az.core.AzureRequest;
import io.floci.az.services.storageaccounts.StorageDataRoles.Action;
import io.floci.az.services.storageaccounts.StorageDataRoles.Operation;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * The RBAC actions of a Blob request, from Learn's "Authorize with Microsoft Entra ID" (Storage REST), "Permissions
 * for Blob service operations". An operation on the service is scoped to the account, any other to its container,
 * the lowest scope a role is assigned at.
 *
 * <p>Not covered, and so not checked by role: the Data Lake endpoint, whose operations that table does not list;
 * and the preflight {@code OPTIONS}, which is anonymous. A Put Blob, a Copy Blob or a Put Blob from URL takes
 * {@code blobs/write} or {@code blobs/add/action}: Learn's "add" for a new blob and "write" to replace one cannot be
 * told apart before the operation runs. The source of a copy is checked apart ({@link #copySource}).
 */
final class BlobRoleActions {

    private static final String CONTAINERS = "blobServices/containers/";
    private static final String BLOBS = CONTAINERS + "blobs/";
    private static final Action READ = Action.data(BLOBS + "read");
    private static final Action WRITE = Action.data(BLOBS + "write");
    private static final Action ADD = Action.data(BLOBS + "add/action");
    private static final Action CONTAINER_WRITE = Action.control(CONTAINERS + "write");
    private static final Action CONTAINER_READ = Action.control(CONTAINERS + "read");

    private BlobRoleActions() {
    }

    /** What the request needs; empty for a request no role is checked for. */
    static Optional<Operation> of(AzureRequest request, String container, String blob) {
        String method = request.method().toUpperCase(Locale.ROOT);
        if ("OPTIONS".equals(method) || BlobServiceHandler.isDataLakeRequest(request)) {
            return Optional.empty();
        }
        Map<String, String> query = request.queryParams();
        String comp = query.getOrDefault("comp", "");
        String restype = query.getOrDefault("restype", "");
        boolean read = "GET".equals(method) || "HEAD".equals(method);
        if ("account".equals(restype) && "properties".equals(comp)) {
            return Optional.of(Operation.of(container.isEmpty() ? "" : scope(container),
                    Action.control("blobServices/getInfo/action")));
        }
        if (container.isEmpty()) {
            return Optional.of(service(method, comp, restype, read));
        }
        String scope = scope(container);
        if (blob == null) {
            return Optional.of(container(method, comp, scope, read));
        }
        return Optional.of(blob(request, method, comp, scope, read));
    }

    /**
     * What reading a copy's source needs: "For source blob in the same storage account:
     * Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read" (Copy Blob, Copy Blob From URL; Put Blob
     * From URL and the other From URL operations read their source the same way), at the source's container.
     */
    static Optional<Operation> copySource(String container) {
        return Optional.of(Operation.of(scope(container), READ));
    }

    private static String scope(String container) {
        return "/blobServices/default/containers/" + container;
    }

    private static Operation service(String method, String comp, String restype, boolean read) {
        if ("service".equals(restype) && ("properties".equals(comp) || "stats".equals(comp))) {
            return Operation.of("", Action.control(read ? "blobServices/read" : "blobServices/write"));
        }
        if ("userdelegationkey".equals(comp)) {
            return Operation.of("", Action.control("blobServices/generateUserDelegationKey/action"));
        }
        if ("blobs".equals(comp)) {
            return Operation.of("", Action.data(BLOBS + "filter/action"));
        }
        if ("batch".equals(comp) && "POST".equals(method)) {
            return Operation.of("", CONTAINER_WRITE);
        }
        return Operation.of("", CONTAINER_READ);
    }

    private static Operation container(String method, String comp, String scope, boolean read) {
        return switch (comp) {
            case "list" -> Operation.of(scope, READ);
            case "blobs" -> Operation.of(scope, Action.data(BLOBS + "filter/action"));
            case "acl" -> Operation.of(scope, Action.control(CONTAINERS + (read ? "getAcl/action" : "setAcl/action")));
            case "batch", "lease", "undelete" -> Operation.of(scope, CONTAINER_WRITE);
            default -> "DELETE".equals(method) ? Operation.of(scope, Action.control(CONTAINERS + "delete"))
                    : Operation.of(scope, read ? CONTAINER_READ : CONTAINER_WRITE);
        };
    }

    private static Operation blob(AzureRequest request, String method, String comp, String scope, boolean read) {
        if ("tags".equals(comp)) {
            return Operation.of(scope, Action.data(BLOBS + (read ? "tags/read" : "tags/write")));
        }
        if ("immutabilityPolicies".equalsIgnoreCase(comp)) {
            return Operation.of(scope, Action.data(BLOBS + "immutableStorage/runAsSuperUser/action"));
        }
        if ("legalhold".equalsIgnoreCase(comp) || "undelete".equals(comp)) {
            return Operation.of(scope, CONTAINER_WRITE);
        }
        if ("DELETE".equals(method)) {
            return Operation.of(scope, Action.data(BLOBS + "delete"));
        }
        if (read || ("POST".equals(method) && "query".equals(comp))) {
            return Operation.of(scope, READ);
        }
        boolean creates = comp.isEmpty() || List.of("snapshot", "appendblock", "incrementalcopy").contains(comp)
                || ("copy".equals(comp) && request.headers().getHeaderString("x-ms-copy-action") == null);
        return creates ? Operation.either(scope, WRITE, ADD) : Operation.of(scope, WRITE);
    }
}
