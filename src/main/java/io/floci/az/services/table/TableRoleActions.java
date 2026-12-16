package io.floci.az.services.table;

import io.floci.az.core.AzureRequest;
import io.floci.az.services.storageaccounts.StorageDataRoles.Action;
import io.floci.az.services.storageaccounts.StorageDataRoles.Operation;

import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * The RBAC actions of a Table request, from Learn's "Authorize with Microsoft Entra ID" (Storage REST), "Permissions
 * for Table service operations". An entity operation takes its actions from the permission a SAS would need for it
 * ({@link TableAccessGate#requiredPermissions}): query {@code entities/read}; insert {@code entities/write} or
 * {@code add/action}; update or merge {@code entities/write} or {@code update/action}; an upsert (no
 * {@code If-Match}) {@code entities/write}, or {@code add/action} and {@code update/action}; delete
 * {@code entities/delete}. Query Tables and Create Table are scoped to the account (the table a create names does not
 * exist yet), any other operation to its table. A {@code $batch} is checked operation by operation, as Learn's
 * "Sub-operation authorizes separately" says.
 */
final class TableRoleActions {

    private static final String TABLES = "tableServices/tables/";
    private static final String ENTITIES = TABLES + "entities/";
    private static final Action WRITE = Action.data(ENTITIES + "write");
    private static final Action ADD = Action.data(ENTITIES + "add/action");
    private static final Action UPDATE = Action.data(ENTITIES + "update/action");

    private TableRoleActions() {
    }

    /** What the request needs; empty for a request no role is checked for (the preflight, a batch's envelope). */
    static Optional<Operation> of(AzureRequest request) {
        String method = request.method().toUpperCase(Locale.ROOT);
        String path = request.resourcePath() == null ? "" : request.resourcePath();
        TableAccessGate.Target target = TableAccessGate.target(request);
        if ("OPTIONS".equals(method) || target == TableAccessGate.Target.BATCH) {
            return Optional.empty();
        }
        boolean read = "GET".equals(method) || "HEAD".equals(method);
        if ((path.isEmpty() || "/".equals(path)) && "service".equals(request.queryParams().get("restype"))) {
            // Get Table Service Stats, routed with the entities by the gate's target.
            return Optional.of(Operation.of("", Action.control(read ? "tableServices/read" : "tableServices/write")));
        }
        return Optional.of(switch (target) {
            case SERVICE_PROPERTIES -> Operation.of("", Action.control(read ? "tableServices/read"
                    : "tableServices/write"));
            case TABLES_READ -> Operation.of("", Action.control(TABLES + "read"));
            case TABLES_WRITE -> "DELETE".equals(method)
                    ? Operation.of(scope(quotedName(path)), Action.control(TABLES + "delete"))
                    : Operation.of("", Action.control(TABLES + "write"));
            case ACL -> Operation.of(scope(tableName(path)), Action.control(TABLES + (read ? "getAcl/action"
                    : "setAcl/action")));
            default -> entity(scope(tableName(path)), TableAccessGate.entityPermissions(request, entityKeys(path)));
        });
    }

    /** One operation of a {@code $batch} on {@code table}, with the permission letters a SAS would need. */
    static Operation batchOperation(String table, String permissions) {
        return entity(scope(table), permissions);
    }

    private static Operation entity(String scope, String permissions) {
        return switch (permissions) {
            case "r" -> Operation.of(scope, Action.data(ENTITIES + "read"));
            case "d" -> Operation.of(scope, Action.data(ENTITIES + "delete"));
            case "a" -> Operation.either(scope, WRITE, ADD);
            case "u" -> Operation.either(scope, WRITE, UPDATE);
            default -> new Operation(scope, List.of(List.of(WRITE), List.of(ADD, UPDATE)));
        };
    }

    private static String scope(String table) {
        return "/tableServices/default/tables/" + table;
    }

    /** The table of an entity or ACL path: {@code t}, {@code t()} or {@code t(PartitionKey='p',RowKey='r')}. */
    private static String tableName(String path) {
        String trimmed = path.startsWith("/") ? path.substring(1) : path;
        int end = trimmed.indexOf('(');
        int slash = trimmed.indexOf('/');
        if (slash >= 0 && (end < 0 || slash < end)) {
            end = slash;
        }
        return end < 0 ? trimmed : trimmed.substring(0, end);
    }

    /** The table {@code Tables('t')} names. */
    private static String quotedName(String path) {
        int open = path.indexOf('\'');
        int close = path.lastIndexOf('\'');
        return open >= 0 && close > open ? path.substring(open + 1, close) : "";
    }

    private static String entityKeys(String path) {
        int paren = path.indexOf('(');
        int close = path.lastIndexOf(')');
        return paren >= 0 && close > paren ? path.substring(paren + 1, close) : "";
    }
}
