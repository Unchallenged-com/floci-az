package io.floci.az.services.blob;

import java.util.List;

/**
 * The body of Set Access Control Recursive ({@code SetAccessControlRecursiveResponse} in Learn's Path - Update), its
 * fields in the order the Java SDK's recorded live tests show them.
 */
public record DataLakeAclChangeResponse(
        int directoriesSuccessful,
        List<FailedEntry> failedEntries,
        int failureCount,
        int filesSuccessful
) {

    /** A path the change could not be applied to: its name in the filesystem and {@code FILE} or {@code DIRECTORY}. */
    public record FailedEntry(String errorMessage, String name, String type) {
    }
}
