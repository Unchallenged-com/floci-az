package io.floci.az.services.blob;

import io.floci.az.core.AzureRequest;
import io.floci.az.services.storageaccounts.StorageDataRoles.Caller;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

import static io.floci.az.services.blob.DataLakeAcl.EXECUTE;
import static io.floci.az.services.blob.DataLakeAcl.READ;
import static io.floci.az.services.blob.DataLakeAcl.WRITE;

/**
 * Whether the POSIX ACLs of a hierarchical namespace account grant a request its caller's roles do not allow, on the
 * Data Lake or the Blob endpoint. The permissions each operation needs are those of Learn's "Access control lists
 * (ACLs) in Azure Data Lake Storage", "Common scenarios for ACL permissions": reading a file takes read on it,
 * appending read and write, creating or updating a file write and execute on its parent, deleting a file write and
 * execute on its parent, deleting a directory also read, write and execute on it and every directory in it, listing a
 * directory read and execute on it; and execute on every directory above the path ("to grant a security principal
 * read or write access to a file, you need to give the security principal Execute permissions to the root folder of
 * the container, and to each folder in the hierarchy of folders that lead to the file"). Learn's "Permissions table:
 * Combining Azure RBAC, ABAC, and ACLs" lets a role's read stand for the ACL's: the Storage Blob Data Reader appends
 * with {@code -W-} on the file. The operations Learn's tables leave out follow the HDFS permissions guide Learn points
 * to for its model: a rename takes write on the source's parent and on the destination's, setting properties write on
 * the path, reading properties read, reading status or access control nothing but execute above the path; the owner
 * changes its path's permissions, ACL and, as a member of the new group, owning group, and nothing else changes its
 * owner. A write on a parent whose sticky bit is set (Learn's "The sticky bit in Data Lake Storage") also needs the
 * caller to own the parent or the child, for a delete or a rename. Check Access ({@code action=checkAccess}) asks
 * whether the ACL grants the permissions of its {@code fsAction} on the path, with execute above it, as Learn's Path
 * Get Properties page describes the parameter. Set Access Control Recursive takes execute above the path; which paths
 * it changes is decided path by path ({@link BlobAccessGate#accessControlChangeable}).
 */
final class DataLakeAclChecks {

    private static final String READ_ACTION = "blobServices/containers/blobs/read";

    private final DataLakeNamespace namespace;
    private final String filesystem;
    private final Caller caller;
    private final boolean actsAsOwner;

    private DataLakeAclChecks(DataLakeNamespace namespace, String filesystem, Caller caller) {
        this(namespace, filesystem, caller, false);
    }

    /**
     * @param actsAsOwner whether the caller acts as the owner where a sticky bit asks for one, as a SAS granting
     *                    Ownership ({@code o}) does
     */
    private DataLakeAclChecks(DataLakeNamespace namespace, String filesystem, Caller caller, boolean actsAsOwner) {
        this.namespace = namespace;
        this.filesystem = filesystem;
        this.caller = caller;
        this.actsAsOwner = actsAsOwner;
    }

    /**
     * Whether the ACLs grant {@code request} to {@code caller}; false for an operation no ACL grants (a filesystem
     * operation, a tag, a lease, a copy).
     *
     * @param path the path in the filesystem, or {@code null} for the filesystem itself or its root
     */
    static boolean grants(DataLakeNamespace namespace, AzureRequest request, String filesystem, String path,
                          Caller caller) {
        return verdict(namespace, request, filesystem, path, caller, false).orElse(false);
    }

    /**
     * Whether the ACLs refuse {@code request} to {@code caller}: an operation they cover and do not grant. An
     * operation they do not cover is not refused.
     */
    static boolean refuses(DataLakeNamespace namespace, AzureRequest request, String filesystem, String path,
                           Caller caller) {
        return refuses(namespace, request, filesystem, path, caller, false);
    }

    /**
     * As {@link #refuses(DataLakeNamespace, AzureRequest, String, String, Caller)}, for the object id of a user
     * delegation SAS's {@code suoid}: with Ownership ({@code o}) in the SAS, it acts as the owner under a sticky bit
     * (Learn's "Create a user delegation SAS": Ownership "enables the caller [...] to act as the owner when the caller
     * renames or deletes a directory or blob within a directory that has the sticky bit set").
     */
    static boolean refuses(DataLakeNamespace namespace, AzureRequest request, String filesystem, String path,
                           Caller caller, boolean actsAsOwner) {
        return verdict(namespace, request, filesystem, path, caller, actsAsOwner).map(granted -> !granted)
                .orElse(false);
    }

    /** Whether the ACLs let {@code caller} read the file {@code path} of {@code filesystem}, a copy's source. */
    static boolean readable(DataLakeNamespace namespace, String filesystem, String path, Caller caller) {
        return new DataLakeAclChecks(namespace, filesystem, caller).read(normalize(path));
    }

    /** Whether the ACLs grant {@code request}, or empty for an operation they do not cover. */
    private static Optional<Boolean> verdict(DataLakeNamespace namespace, AzureRequest request, String filesystem,
                                             String path, Caller caller, boolean actsAsOwner) {
        if (filesystem.isEmpty()) {
            return Optional.empty();
        }
        DataLakeAclChecks checks = new DataLakeAclChecks(namespace, filesystem, caller, actsAsOwner);
        String normalized = normalize(path);
        return BlobServiceHandler.isDataLakeRequest(request)
                ? checks.dataLake(request, normalized) : checks.blob(request, normalized, path == null);
    }

    private Optional<Boolean> dataLake(AzureRequest request, String path) {
        String method = request.method().toUpperCase(Locale.ROOT);
        Map<String, String> query = request.queryParams();
        String action = query.getOrDefault("action", "");
        if ("filesystem".equals(query.get("resource"))) {
            return "GET".equals(method) ? Optional.of(list(normalize(query.get("directory")))) : Optional.empty();
        }
        String renameSource = request.headers().getHeaderString("x-ms-rename-source");
        if ("PUT".equals(method) && renameSource != null) {
            BlobServiceHandler.RenameSource source = BlobServiceHandler.parseDataLakeRenameSource(renameSource);
            if (source == null || !source.filesystem().equals(filesystem)) {
                return Optional.empty();
            }
            return Optional.of(rename(normalize(source.path()), path));
        }
        return switch (method) {
            case "GET" -> Optional.of(read(path));
            case "HEAD" -> switch (action) {
                case "" -> Optional.of(read(path));
                case "getStatus", "getAccessControl" -> Optional.of(traverse(path));
                case "checkAccess" -> Optional.of(traverse(path) && has(path, fsAction(query.get("fsAction"))));
                default -> Optional.empty();
            };
            case "DELETE" -> Optional.of(delete(path));
            case "PUT", "PATCH" -> switch (action) {
                case "" -> query.get("resource") != null ? Optional.of(create(path)) : Optional.empty();
                case "append", "flush" -> Optional.of(append(path));
                case "setProperties" -> Optional.of(write(path));
                case "setAccessControl" -> Optional.of(owns(request, path));
                case "setAccessControlRecursive" -> Optional.of(traverse(path));
                default -> Optional.empty();
            };
            default -> Optional.empty();
        };
    }

    private Optional<Boolean> blob(AzureRequest request, String path, boolean container) {
        String method = request.method().toUpperCase(Locale.ROOT);
        Map<String, String> query = request.queryParams();
        String comp = query.getOrDefault("comp", "");
        if (container) {
            return "GET".equals(method) && "list".equals(comp)
                    ? Optional.of(list(prefixDirectory(query.get("prefix")))) : Optional.empty();
        }
        boolean read = "GET".equals(method) || "HEAD".equals(method);
        if (read) {
            return "".equals(comp) || "metadata".equals(comp) ? Optional.of(read(path)) : Optional.empty();
        }
        if ("DELETE".equals(method)) {
            return comp.isEmpty() ? Optional.of(delete(path)) : Optional.empty();
        }
        if (!"PUT".equals(method) || request.headers().getHeaderString("x-ms-copy-source") != null) {
            return Optional.empty();
        }
        return switch (comp) {
            case "", "block", "blocklist" -> Optional.of(create(path));
            case "appendblock" -> Optional.of(append(path));
            case "metadata", "properties" -> Optional.of(write(path));
            default -> Optional.empty();
        };
    }

    /**
     * Whether a request by {@code agent}, the {@code saoid} of a user delegation SAS, oversteps what that object id
     * may do (Learn's "Create a user delegation SAS", "Specify a signed user object ID for a security principal"):
     * Path Create or Set Access Control naming a new owner other than itself or a new owning group it is not a member
     * of; Set Access Control with new permissions or a new ACL on a path it does not own, when the SAS does not grant
     * Ownership with Permissions; or a delete or a rename of a path whose parent has the sticky bit, when it owns
     * neither and the SAS does not grant Ownership ("the object ID of the owner of the parent directory or the owner of
     * the resource must match the value specified by the object ID").
     *
     * @param ownershipAndPermissions whether the SAS grants Ownership ({@code o}) and Permissions ({@code p})
     * @param ownership               whether the SAS grants Ownership ({@code o})
     */
    static boolean overstepsAuthorizedObjectId(DataLakeNamespace namespace, AzureRequest request, String filesystem,
                                               String path, Caller agent, boolean ownershipAndPermissions,
                                               boolean ownership) {
        boolean setAccessControl = BlobServiceHandler.isDataLakeRequest(request)
                && "setAccessControl".equals(request.queryParams().get("action"));
        if ((setAccessControl || isPathCreate(request)) && namesAnotherOwnerOrGroup(request, agent)) {
            return true;
        }
        if (setAccessControl) {
            boolean permissions = request.headers().getHeaderString("x-ms-permissions") != null
                    || request.headers().getHeaderString("x-ms-acl") != null;
            return permissions && !ownershipAndPermissions
                    && new DataLakeAclChecks(namespace, filesystem, agent).notOwned(normalize(path));
        }
        return !ownership && stickyRefuses(namespace, request, filesystem, path, agent);
    }

    /**
     * Whether Path Create by {@code agent}, the object id of a user delegation SAS's {@code suoid}, names a new owner
     * other than itself or a new owning group it is not a member of, which Learn's "Create a user delegation SAS"
     * forbids an object id named in the SAS.
     */
    static boolean createsForAnother(AzureRequest request, Caller agent) {
        return isPathCreate(request) && namesAnotherOwnerOrGroup(request, agent);
    }

    /** Data Lake Path Create of a file or directory, not a rename. */
    private static boolean isPathCreate(AzureRequest request) {
        return BlobServiceHandler.isDataLakeRequest(request) && "PUT".equalsIgnoreCase(request.method())
                && request.queryParams().get("resource") != null
                && request.headers().getHeaderString("x-ms-rename-source") == null;
    }

    private static boolean namesAnotherOwnerOrGroup(AzureRequest request, Caller agent) {
        String newOwner = request.headers().getHeaderString("x-ms-owner");
        if (newOwner != null && !newOwner.isBlank() && !newOwner.trim().equalsIgnoreCase(agent.objectId())) {
            return true;
        }
        String newGroup = request.headers().getHeaderString("x-ms-group");
        return newGroup != null && !newGroup.isBlank()
                && !agent.groups().contains(newGroup.trim().toLowerCase(Locale.ROOT));
    }

    /**
     * Whether {@code request} deletes or renames a path whose parent has the sticky bit while {@code caller} owns
     * neither: a Data Lake Path Delete or Delete Blob of {@code path}, or a Data Lake rename of its source.
     */
    private static boolean stickyRefuses(DataLakeNamespace namespace, AzureRequest request, String filesystem,
                                         String path, Caller caller) {
        String method = request.method().toUpperCase(Locale.ROOT);
        Map<String, String> query = request.queryParams();
        if (path == null || path.isEmpty() || filesystem.isEmpty()) {
            return false;
        }
        boolean dataLake = BlobServiceHandler.isDataLakeRequest(request);
        if ("DELETE".equals(method) && (dataLake || (query.get("comp") == null && query.get("snapshot") == null
                && query.get("versionid") == null))) {
            return new DataLakeAclChecks(namespace, filesystem, caller).stickyKeepsOut(normalize(path));
        }
        String renameSource = request.headers().getHeaderString("x-ms-rename-source");
        if (!dataLake || !"PUT".equals(method) || renameSource == null) {
            return false;
        }
        BlobServiceHandler.RenameSource source = BlobServiceHandler.parseDataLakeRenameSource(renameSource);
        return source != null && new DataLakeAclChecks(namespace, source.filesystem(), caller)
                .stickyKeepsOut(normalize(source.path()));
    }

    /** Whether {@code path} exists and the caller does not own it; a missing path is the handler's 404. */
    private boolean notOwned(String path) {
        Optional<DataLakeNamespace.Path> target = namespace.path(filesystem, path);
        return target.isPresent() && !owner(target);
    }

    /** The permissions of Check Access's {@code fsAction} ({@code r-x}); none for a value the handler refuses. */
    private static int fsAction(String value) {
        if (value == null || !value.matches("[rwx-]{1,3}")) {
            return 0;
        }
        return (value.indexOf('r') >= 0 ? READ : 0) | (value.indexOf('w') >= 0 ? WRITE : 0)
                | (value.indexOf('x') >= 0 ? EXECUTE : 0);
    }

    /** A listing's directory: the prefix up to its last {@code /}, the root without one. */
    private static String prefixDirectory(String prefix) {
        if (prefix == null) {
            return "";
        }
        int slash = prefix.lastIndexOf('/');
        return slash < 0 ? "" : normalize(prefix.substring(0, slash));
    }

    private boolean read(String path) {
        return traverse(path) && has(path, readBit());
    }

    private boolean write(String path) {
        return traverse(path) && has(path, WRITE);
    }

    private boolean append(String path) {
        return traverse(path) && has(path, readBit() | WRITE);
    }

    private boolean list(String directory) {
        return traverse(directory) && has(directory, readBit() | EXECUTE);
    }

    /** Write and execute on the closest directory above {@code path} that exists, the one a create writes into. */
    private boolean create(String path) {
        String ancestor = parent(path);
        while (!ancestor.isEmpty() && namespace.path(filesystem, ancestor).isEmpty()) {
            ancestor = parent(ancestor);
        }
        return traverse(ancestor) && has(ancestor, WRITE | EXECUTE);
    }

    private boolean delete(String path) {
        if (path.isEmpty() || !traverse(path) || !writableParent(path)) {
            return false;
        }
        Optional<DataLakeNamespace.Path> target = namespace.path(filesystem, path);
        if (target.isEmpty() || !target.get().directory()) {
            return true;
        }
        List<String> directories = new ArrayList<>(namespace.directoriesUnder(filesystem, path));
        directories.add(path);
        return directories.stream().allMatch(directory -> has(directory, READ | WRITE | EXECUTE));
    }

    private boolean rename(String source, String destination) {
        return !source.isEmpty() && traverse(source) && writableParent(source) && create(destination);
    }

    /**
     * Write on the parent of {@code path} and, under a sticky bit, ownership of the parent or of {@code path}, unless
     * the caller acts as the owner.
     */
    private boolean writableParent(String path) {
        return has(parent(path), WRITE) && (actsAsOwner || !stickyKeepsOut(path));
    }

    /** Whether the parent of {@code path} has the sticky bit and the caller owns neither it nor {@code path}. */
    private boolean stickyKeepsOut(String path) {
        Optional<DataLakeNamespace.Path> directory = namespace.path(filesystem, parent(path));
        if (directory.isEmpty() || !DataLakeAcl.sticky(directory.get().permissions())) {
            return false;
        }
        return !owner(directory) && !owner(namespace.path(filesystem, path));
    }

    /**
     * Set Access Control by the path's owner: new permissions or ACL, and an owning group the owner is a member of;
     * never a new owner.
     */
    private boolean owns(AzureRequest request, String path) {
        String newOwner = request.headers().getHeaderString("x-ms-owner");
        String newGroup = request.headers().getHeaderString("x-ms-group");
        if (newOwner != null && !newOwner.isBlank()) {
            return false;
        }
        if (newGroup != null && !newGroup.isBlank()
                && !caller.groups().contains(newGroup.trim().toLowerCase(Locale.ROOT))) {
            return false;
        }
        Optional<DataLakeNamespace.Path> target = namespace.path(filesystem, path);
        return traverse(path) && (target.isEmpty() || owner(target));
    }

    private boolean owner(Optional<DataLakeNamespace.Path> path) {
        return path.isPresent() && caller.objectId().equalsIgnoreCase(path.get().owner());
    }

    /** Execute on every existing directory above {@code path}, the root included. */
    private boolean traverse(String path) {
        if (path.isEmpty()) {
            return true;
        }
        List<String> segments = Arrays.asList(path.split("/"));
        for (int depth = 0; depth < segments.size(); depth++) {
            String ancestor = String.join("/", segments.subList(0, depth));
            Optional<DataLakeNamespace.Path> directory = namespace.path(filesystem, ancestor);
            if (directory.isEmpty()) {
                return true;
            }
            if (!granted(directory.get(), EXECUTE)) {
                return false;
            }
        }
        return true;
    }

    /** Whether the ACL of {@code path} grants {@code desired}; a missing path is the handler's 404, not a refusal. */
    private boolean has(String path, int desired) {
        return namespace.path(filesystem, path).map(found -> granted(found, desired)).orElse(true);
    }

    private boolean granted(DataLakeNamespace.Path path, int desired) {
        return desired == 0 || DataLakeAcl.parse(path.acl())
                .grants(path.owner(), path.group(), caller.objectId(), caller.groups(), desired);
    }

    /** The read bit, unless a role already allows the caller to read. */
    private int readBit() {
        return caller.holdsDataAction().test(READ_ACTION) ? 0 : READ;
    }

    private static String parent(String path) {
        int slash = path.lastIndexOf('/');
        return slash < 0 ? "" : path.substring(0, slash);
    }

    private static String normalize(String path) {
        if (path == null) {
            return "";
        }
        return String.join("/", Arrays.stream(path.split("/"))
                .filter(segment -> !segment.isEmpty() && !".".equals(segment)).toList());
    }
}
