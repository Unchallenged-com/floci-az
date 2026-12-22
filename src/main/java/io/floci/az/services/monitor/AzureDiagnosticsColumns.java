package io.floci.az.services.monitor;

import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Predicate;

/**
 * The columns of each workspace's {@code AzureDiagnostics} table. The table starts with at least 200 columns; a field
 * no column takes gets a new one while the table holds fewer than 500, and goes into the dynamic
 * {@code AdditionalFields} column once it holds 500, as the AzureDiagnostics table reference describes.
 */
final class AzureDiagnosticsColumns {

    static final String TABLE = "AzureDiagnostics";
    static final String ADDITIONAL_FIELDS = "AdditionalFields";
    static final int MAX_COLUMNS = 500;
    /** The columns every workspace's table holds before any record adds one, at a minimum. */
    static final int INITIAL_COLUMNS = 200;
    /**
     * The initial columns the table reference lists, and the standard columns every table has, which it leaves out.
     * They are fewer than {@link #INITIAL_COLUMNS}: the others are not named anywhere, so a field of theirs counts as
     * a new column.
     */
    private static final Set<String> INITIAL = Set.of(
        "action_id_s", "action_name_s", "action_s", "ActivityId_g", "AdditionalFields", "AdHocOrScheduledJob_s",
        "application_name_s", "audit_schema_version_d", "avg_cpu_percent_s", "avg_mean_time_s", "backendHostname_s",
        "Caller_s", "callerId_s", "CallerIPAddress", "calls_s", "Category", "client_ip_s", "clientInfo_s",
        "clientIP_s", "clientIp_s", "clientIpAddress_s", "clientPort_d", "code_s", "collectionName_s",
        "conditions_destinationIP_s", "conditions_destinationPortRange_s", "conditions_None_s",
        "conditions_protocols_s", "conditions_sourceIP_s", "conditions_sourcePortRange_s", "CorrelationId",
        "count_executions_d", "cpu_time_d", "database_name_s", "database_principal_name_s", "DatabaseName_s",
        "db_id_s", "direction_s", "dop_d", "duration_d", "duration_milliseconds_d", "DurationMs",
        "ElasticPoolName_s", "endTime_t", "Environment_s", "error_code_s", "error_message_s", "errorLevel_s",
        "event_class_s", "event_s", "event_subclass_s", "event_time_t", "EventName_s", "execution_type_d",
        "executionInfo_endTime_t", "executionInfo_exitCode_d", "executionInfo_startTime_t", "host_s", "httpMethod_s",
        "httpStatus_d", "httpStatusCode_d", "httpStatusCode_s", "httpVersion_s", "id_s", "identity_claim_appid_g",
        "identity_claim_ipaddr_s", "instanceId_s", "interval_end_time_d", "interval_start_time_d", "ip_s",
        "is_column_permission_s", "isAccessPolicyMatch_b", "JobDurationInSecs_s", "JobFailureCode_s", "JobId_g",
        "jobId_s", "JobOperation_s", "JobOperationSubType_s", "JobStartDateTime_s", "JobStatus_s", "JobUniqueId_g",
        "Level", "log_bytes_used_d", "logical_io_reads_d", "logical_io_writes_d", "LogicalServerName_s",
        "macAddress_s", "matchedConnections_d", "max_cpu_time_d", "max_dop_d", "max_duration_d",
        "max_log_bytes_used_d", "max_logical_io_reads_d", "max_logical_io_writes_d", "max_num_physical_io_reads_d",
        "max_physical_io_reads_d", "max_query_max_used_memory_d", "max_rowcount_d", "max_time_s", "mean_time_s",
        "Message", "min_time_s", "msg_s", "num_physical_io_reads_d", "object_id_d", "object_name_s", "OperationName",
        "OperationVersion", "partitionKey_s", "physical_io_reads_d", "plan_id_d", "policy_s", "policyMode_s",
        "primaryIPv4Address_s", "priority_d", "properties_enabledForDeployment_b",
        "properties_enabledForDiskEncryption_b", "properties_enabledForTemplateDeployment_b", "properties_s",
        "properties_sku_Family_s", "properties_sku_Name_s", "properties_tenantId_g", "query_hash_s", "query_id_d",
        "query_max_used_memory_d", "query_plan_hash_s", "query_time_d", "querytext_s", "receivedBytes_d", "Region_s",
        "requestCharge_s", "requestQuery_s", "requestResourceId_s", "requestResourceType_s", "requestUri_s",
        "reserved_storage_mb_s", "Resource", "resource_actionName_s", "resource_location_s",
        "resource_originRunId_s", "resource_resourceGroupName_s", "resource_runId_s", "resource_subscriptionId_g",
        "resource_triggerName_s", "resource_workflowId_g", "resource_workflowName_s", "ResourceGroup", "_ResourceId",
        "ResourceProvider", "ResourceType", "response_rows_d", "resultCode_s", "ResultDescription",
        "resultDescription_ChildJobs_s", "resultDescription_ErrorJobs_s", "resultMessage_s", "ResultSignature",
        "ResultType", "rootCauseAnalysis_s", "routingRuleName_s", "rowcount_d", "ruleName_s", "RunbookName_s",
        "RunOn_s", "schema_name_s", "sentBytes_d", "sequence_group_id_g", "sequence_number_d",
        "server_principal_sid_s", "session_id_d",
        "SourceSystem", "SubscriptionId", "TenantId", "TimeGenerated", "Type", "ResourceId");

    private final Function<String, Collection<Map<String, Object>>> storedRows;
    private final Map<String, Set<String>> added = new HashMap<>();

    /** @param storedRows the {@code AzureDiagnostics} rows a workspace already keeps, by the workspace's customer id */
    AzureDiagnosticsColumns(Function<String, Collection<Map<String, Object>>> storedRows) {
        this.storedRows = storedRows;
    }

    /** Whether a field of the workspace's rows has, or now gets, its own {@code column}. */
    Predicate<String> of(String workspaceId) {
        return column -> admits(workspaceId, column);
    }

    private synchronized boolean admits(String workspaceId, String column) {
        if (INITIAL.contains(column)) {
            return true;
        }
        Set<String> columns = added.computeIfAbsent(workspaceId, this::addedByStoredRows);
        if (columns.contains(column)) {
            return true;
        }
        if (INITIAL_COLUMNS + columns.size() >= MAX_COLUMNS) {
            return false;
        }
        columns.add(column);
        return true;
    }

    /** The columns the workspace's kept rows added, so that a restart on persistent storage keeps the count. */
    private Set<String> addedByStoredRows(String workspaceId) {
        Set<String> columns = new HashSet<>();
        for (Map<String, Object> row : storedRows.apply(workspaceId)) {
            for (String column : row.keySet()) {
                if (!INITIAL.contains(column)) {
                    columns.add(column);
                }
            }
        }
        return columns;
    }

    synchronized void clear() {
        added.clear();
    }

    /** The type the query answers for a column of the table it types apart from its values, or null. */
    static String columnType(String column) {
        return ADDITIONAL_FIELDS.equals(column) ? "dynamic" : null;
    }
}
