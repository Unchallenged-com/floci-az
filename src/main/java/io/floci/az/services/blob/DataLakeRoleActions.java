package io.floci.az.services.blob;

import io.floci.az.core.AzureRequest;
import io.floci.az.services.storageaccounts.StorageDataRoles.Action;
import io.floci.az.services.storageaccounts.StorageDataRoles.Operation;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * The RBAC actions of a Data Lake ({@code dfs}) request, and what a hierarchical namespace adds to every data
 * operation. Learn's "Permissions for calling data operations" lists no Data Lake operation, so each takes the action
 * of the Blob operation it matches in that table: List Paths is List Blobs ({@code blobs/read}), reading a path or its
 * properties, status or access control is Get Blob ({@code blobs/read}), creating a file or directory, appending and
 * flushing is Put Blob or Append Block ({@code blobs/write} or {@code blobs/add/action}), Set Properties is Set Blob
 * Metadata ({@code blobs/write}), Lease Path is Lease Blob ({@code blobs/write}), Delete Path is Delete Blob
 * ({@code blobs/delete}), and the filesystem operations are the container's (Create, Get Properties, Set Metadata,
 * Delete Container). Learn's "Actions and attributes for Azure role assignment conditions for Azure Storage" names
 * the rest: "Rename a file or a directory" is {@code blobs/move/action}, "Modify permissions of a blob"
 * {@code blobs/modifyPermissions/action} and "Change ownership of a blob" {@code blobs/manageOwnership/action}; and,
 * on an account with a hierarchical namespace, "All data operations for accounts with hierarchical namespace
 * enabled" is {@code blobs/runAsSuperUser/action} ({@link #onHierarchicalNamespace}). Every operation on a path is
 * scoped to its filesystem, the lowest scope a role is assigned at.
 */
final class DataLakeRoleActions {

    private static final String CONTAINERS = "blobServices/containers/";
    private static final String BLOBS = CONTAINERS + "blobs/";
    private static final Action READ = Action.data(BLOBS + "read");
    private static final Action WRITE = Action.data(BLOBS + "write");
    private static final Action ADD = Action.data(BLOBS + "add/action");
    private static final Action DELETE = Action.data(BLOBS + "delete");
    private static final Action MOVE = Action.data(BLOBS + "move/action");
    private static final Action MODIFY_PERMISSIONS = Action.data(BLOBS + "modifyPermissions/action");
    private static final Action MANAGE_OWNERSHIP = Action.data(BLOBS + "manageOwnership/action");
    private static final Action RUN_AS_SUPER_USER = Action.data(BLOBS + "runAsSuperUser/action");

    private DataLakeRoleActions() {
    }

    /**
     * What a Data Lake request needs; empty for a request no role is checked for: the preflight {@code OPTIONS}, which
     * is anonymous, and a shape the handler does not serve.
     *
     * @param path the path in the filesystem, or {@code null} for the filesystem itself or its root directory
     */
    static Optional<Operation> of(AzureRequest request, String filesystem, String path) {
        String method = request.method().toUpperCase(Locale.ROOT);
        if ("OPTIONS".equals(method)) {
            return Optional.empty();
        }
        if (filesystem.isEmpty()) {
            // List Filesystems is List Containers.
            return Optional.of(Operation.of("", Action.control(CONTAINERS + "read")));
        }
        String scope = scope(filesystem);
        Map<String, String> query = request.queryParams();
        if (query.containsKey("restype") || query.containsKey("comp")) {
            // A Blob operation sent to the Data Lake host, as the Data Lake SDKs send some (Create File System is
            // Create Container): the handler serves it as one.
            return BlobRoleActions.of(request, filesystem, path);
        }
        if (path == null && "filesystem".equals(query.get("resource"))) {
            return filesystem(request, method, scope);
        }
        if (request.headers().getHeaderString("x-ms-rename-source") != null && "PUT".equals(method)) {
            return Optional.of(Operation.of(scope, MOVE));
        }
        String action = query.getOrDefault("action", "");
        return switch (method) {
            case "GET", "HEAD" -> Optional.of(Operation.of(scope, READ));
            case "DELETE" -> Optional.of(Operation.of(scope, DELETE));
            case "POST" -> request.headers().getHeaderString("x-ms-lease-action") != null
                    ? Optional.of(Operation.of(scope, WRITE)) : Optional.empty();
            case "PUT", "PATCH" -> update(request, action, scope);
            default -> Optional.empty();
        };
    }

    /** The source side of a rename: {@code blobs/move/action} in the source's filesystem. */
    static Optional<Operation> renameSource(String filesystem) {
        return Optional.of(Operation.of(scope(filesystem), MOVE));
    }

    /**
     * {@code operation} on an account with a hierarchical namespace, where {@code blobs/runAsSuperUser/action} alone
     * allows any data operation; an operation of control-plane actions alone is left as it is.
     */
    static Operation onHierarchicalNamespace(Operation operation) {
        boolean data = operation.anyOf().stream().flatMap(List::stream).anyMatch(Action::data);
        if (!data) {
            return operation;
        }
        List<List<Action>> anyOf = new ArrayList<>(operation.anyOf());
        anyOf.add(List.of(RUN_AS_SUPER_USER));
        return new Operation(operation.scope(), anyOf);
    }

    private static String scope(String filesystem) {
        return "/blobServices/default/containers/" + filesystem;
    }

    private static Optional<Operation> filesystem(AzureRequest request, String method, String scope) {
        return switch (method) {
            case "GET" -> Optional.of(Operation.of(scope, READ));
            case "HEAD" -> Optional.of(Operation.of(scope, Action.control(CONTAINERS + "read")));
            case "DELETE" -> Optional.of(Operation.of(scope, Action.control(CONTAINERS + "delete")));
            case "PUT", "PATCH" -> Optional.of(Operation.of(scope, Action.control(CONTAINERS + "write")));
            default -> Optional.empty();
        };
    }

    /**
     * Create Path, and Update Path's actions. Set Access Control takes {@code manageOwnership} for a new owner or group
     * and {@code modifyPermissions} for new permissions or ACL, both when it sets both; with neither it changes
     * nothing, and takes {@code modifyPermissions}. Set Access Control Recursive sets ACLs only.
     */
    private static Optional<Operation> update(AzureRequest request, String action, String scope) {
        return switch (action) {
            case "" -> {
                String resource = request.queryParams().get("resource");
                yield "file".equals(resource) || "directory".equals(resource)
                        ? Optional.of(Operation.either(scope, WRITE, ADD)) : Optional.empty();
            }
            case "append", "flush" -> Optional.of(Operation.either(scope, WRITE, ADD));
            case "setProperties" -> Optional.of(Operation.of(scope, WRITE));
            case "setAccessControlRecursive" -> Optional.of(Operation.of(scope, MODIFY_PERMISSIONS));
            case "setAccessControl" -> Optional.of(accessControl(request, scope));
            default -> Optional.empty();
        };
    }

    private static Operation accessControl(AzureRequest request, String scope) {
        boolean ownership = header(request, "x-ms-owner") || header(request, "x-ms-group");
        boolean permissions = header(request, "x-ms-permissions") || header(request, "x-ms-acl");
        List<Action> needed = new ArrayList<>();
        if (ownership) {
            needed.add(MANAGE_OWNERSHIP);
        }
        if (permissions || !ownership) {
            needed.add(MODIFY_PERMISSIONS);
        }
        return new Operation(scope, List.of(needed));
    }

    private static boolean header(AzureRequest request, String name) {
        String value = request.headers().getHeaderString(name);
        return value != null && !value.isBlank();
    }
}
