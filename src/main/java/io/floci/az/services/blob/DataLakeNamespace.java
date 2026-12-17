package io.floci.az.services.blob;

import java.util.List;
import java.util.Optional;

/** One account's paths, as an access check reads them: the handler's view of what it stores. */
interface DataLakeNamespace {

    /** Whether the account has a hierarchical namespace, where paths carry owners and ACLs. */
    boolean hierarchical();

    /** The path {@code path} of {@code filesystem}, its root for {@code ""}; empty when it does not exist. */
    Optional<Path> path(String filesystem, String path);

    /** Every directory below {@code path} in {@code filesystem}, at any depth. */
    List<String> directoriesUnder(String filesystem, String path);

    /** What an access check reads of a path. */
    record Path(boolean directory, String owner, String group, String permissions, String acl) {
    }
}
