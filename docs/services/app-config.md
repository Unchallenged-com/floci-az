# App Configuration

Compatible with `azure-appconfiguration` SDKs (Java, Python, JavaScript, .NET).

## Features

- **Key-values**: set, get, delete, list with key/label filters
- **Labels**: independent values per (key, label) pair; list distinct labels
- **Feature flags**: first-class support via `.appconfig.featureflag/` prefix and `application/vnd.microsoft.appconfig.ff+json` content-type
- **Revisions**: full revision history on every write; queryable via `GET /revisions`
- **Locks**: lock/unlock individual key-values to prevent modification
- **Snapshots**: point-in-time frozen copies of filtered key-value sets; async provisioning + archive/recover lifecycle
- **ETags**: conditional reads (`If-None-Match`) and conditional writes/deletes (`If-Match`)
- **Composition types**: `key` (deduplicate by key) and `key_label` (keep all key+label pairs)
- **Pagination**: `@nextLink` / `Link` header with opaque `after` continuation tokens (100 items per page)
- **`$select` projection**: return only requested fields (`key`, `value`, `content_type`, `tags`, …)
- **Tags filtering**: `tags=name=value` (repeatable, AND semantics) on key-value and revision lists
- **Time-travel**: `Accept-Datetime` returns the historical value/list as of a point in time
- **Sync-Token**: consistency token returned on every response

## Filtering, pagination & consistency

These behaviors are exercised transparently by the SDKs: the notes below describe the wire behavior.

- **Pagination.** Lists return at most 100 items. When more exist the response body carries a relative
  `@nextLink` (`/kv?api-version=2024-09-01&...&after=<token>`) and a matching `Link: <...>; rel="next"`
  header. The continuation is an opaque base64 `after` token; SDK pagers follow it automatically.
- **`$select`.** Pass `$Select=key,value` (CSV) to project each item down to the requested fields.
- **Tags filtering.** Repeat `tags=env=prod&tags=tier=web` to filter key-values/revisions by **all**
  given tags (AND). Available on `GET /kv` and `GET /revisions`.
- **`Accept-Datetime`.** Send an HTTP-date (or ISO-8601) to read the state as of that moment; resolved
  from the revision history. Note real clients send this at whole-second resolution.
- **`Sync-Token`.** Every response includes a `Sync-Token` header (`<id>=<base64>;sn=<seq>`, monotonic
  per account). The SDK round-trips it to guarantee read-your-writes consistency within a sequence.

### Async snapshot provisioning

`PUT /snapshots/{name}` returns `201` with `status: provisioning` and an `Operation-Location` header.
SDK pollers (`begin_create_snapshot` / `beginCreateSnapshot`) poll `GET /operations?snapshot={name}`,
which reports `Succeeded` and flips the snapshot to `ready`. Provisioning is effectively instantaneous
in the emulator.

!!! note "Out of scope (future work)"
    Dedicated `Check*` HEAD operations with full header parity, problem+json bodies on every non-404
    error path, and snapshot retention/expiry enforcement.

## Management plane (Microsoft.AppConfiguration)

`az appconfig create`, `az appconfig credential list` and `regenerate`, the azurerm resource
`azurerm_app_configuration` and the management SDKs reach floci-az's ARM endpoint:

| Operation | Path under `/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.AppConfiguration` |
|---|---|
| Create or update, get, update (PATCH), delete a store | `configurationStores/{store}` |
| List stores in a resource group or a subscription | `configurationStores` |
| List the access keys | `configurationStores/{store}/listKeys` |
| Regenerate an access key (`{"id": "<key id>"}`) | `configurationStores/{store}/regenerateKey` |

A store is the data-plane account of its name lowercase: its `endpoint` is `http://localhost:4577/{store}-appconfig`
as the caller reached floci-az, and its key-values are that account's. A store has two read-write keys (`Primary`,
`Secondary`) and two read-only keys (`Primary Read Only`, `Secondary Read Only`), each with its connection string
(`Endpoint=...;Id=...;Secret=...`). `regenerateKey` gives the key a new value and keeps its id. As in Azure,
`disableLocalAuth: true` deletes the keys (`listKeys` answers none), and setting it back to `false` makes four new ones.

How it departs from Azure:

- Every write finishes before the response: the body already reads `Succeeded` and no polling header is sent.
- Deleting a store deletes it and its key-values at once: there is no soft delete, so no deleted store to recover
  or purge.
- A key's value is 256 random bits, base64; Azure does not document the format. A `regenerateKey` naming an id the
  store does not have is `400 BadRequest`, in the emulator's words.
- Replicas, private endpoints, snapshots and key-values through ARM are not served.

## Authentication

By default the data plane serves any request, signed or not. With `parity-overrides.strict-app-config-keys` (on
from `parity: strict`) a request is served only when:

- it is signed with the HMAC-SHA256 scheme of Learn's "Azure App Configuration REST API - HMAC authentication" by
  one of the store's current access keys (`Credential` is the key's id, `SignedHeaders` includes `x-ms-date` or
  `Date`, `host` and `x-ms-content-sha256`, the date is within 15 minutes); or
- it carries a Bearer token the emulator's Entra issued for `https://appconfig.azure.com` or `https://azconfig.io`
  (their national counterparts in the other clouds), in the tenant of the store's subscription. Its role is checked
  only with `parity-overrides.strict-data-roles` (see [Data roles](#data-roles)).

The refusals are Learn's, with no body:

| Request | Answer |
|---|---|
| No `Authorization`, or another scheme | `401`, `WWW-Authenticate: HMAC-SHA256, Bearer` |
| A missing `Credential`, `SignedHeaders` or `Signature` | `401`, `error_description="<name> is required"` |
| A required header not signed, or a signed header not sent | `401`, `"<header> is required as a signed header"`, `"Signed request header '<header>' is not provided"` |
| A date that does not parse, or more than 15 minutes away | `401`, `"Invalid access token date"`, `"The access token has expired"` |
| A key id the store does not have (another store's, a regenerated store's after `disableLocalAuth`) | `401`, `"Invalid Credential"` |
| A signature no current key value gives | `401`, `"Invalid Signature"` |
| A write signed with a read-only key | `403` |
| A token not issued by the emulator for App Configuration | `401`, `WWW-Authenticate: HMAC-SHA256, Bearer error="invalid_token", error_description="Authorization token failed validation"` |
| A token of another tenant | `401`, the same header with Learn's wrong-issuer description |

The official SDKs sign as Azure accepts them: azure-data-appconfiguration (Java) signs `Host;Date;x-ms-content-sha256`
and sends `Host` without the port; azure-appconfiguration (Python) signs the URL's host with its port, signs the
path relative to the store's endpoint (here without `/{store}-appconfig`; on Azure the endpoint is the host's root,
so the two are the same) and dates the request `%b, %d %Y %H:%M:%S.%f GMT` rather than RFC 1123. floci-az accepts
both paths and both dates. Both ask Entra for
`https://appconfig.azure.com/.default` on an endpoint that is not an Azure host.

The HMAC `WWW-Authenticate` reads `HMAC-SHA256 error="invalid_token" error_description="...", Bearer`.

Gaps: `x-ms-content-sha256` is checked as a signed header, not against the body (Learn names no refusal for a
mismatch); a data-plane account with no `configurationStores` resource has no keys, so only a Bearer token reaches
it; the per-store audience `https://{store}.azconfig.io`, which neither SDK asks for, is not accepted.

### Data roles

With `parity-overrides.strict-data-roles` (on from `parity: strict`), a request with a Bearer token is served only
when the token's principal (its `oid`), or a group it belongs to, directly or through other groups, holds a role at
the store, its resource group, its subscription, a management group above it or the tenant root, whose
`DataActions` minus `NotDataActions` include the request's data action. The actions are Learn's (Authorization in
Azure App Configuration, Microsoft Entra ID):

| Request | Data action |
|---|---|
| `GET`, `HEAD` on `kv`, `keys`, `labels`, `revisions` | `Microsoft.AppConfiguration/configurationStores/keyValues/read` |
| `PUT` on `kv`, `PUT` and `DELETE` on `locks` | `.../keyValues/write` |
| `DELETE` on `kv` | `.../keyValues/delete` |
| `GET`, `HEAD` on `snapshots`, `operations` | `.../snapshots/read` |
| `PUT` on `snapshots` | `.../snapshots/write` |
| `PATCH` on `snapshots` (archive, recover) | `.../snapshots/archive/action` |

App Configuration Data Reader (`*/read`) reads; App Configuration Data Owner (`*/read`, `*/write`, `*/delete`,
`*/action`) also writes. Owner, Contributor and the other control-plane roles hold no data action. A request
without the role is `403`, with no body, as Learn shows it. An access key is not a role: HMAC requests are not
checked.

Gaps: Learn names no data action for a lock or for `operations`, so a lock is a key-value write and `operations` a
snapshot read; with only the two built-in data roles this changes nothing. A data-plane account with no
`configurationStores` resource has no scope to hold a role at, so every Bearer request to it is `403`. Group
membership is read from the directory at each request, where Azure reads it from the token; an assignment applies
at once, where Azure allows up to 15 minutes. Deny assignments and conditions are not evaluated.

## Endpoint

```
http://localhost:4577/{accountName}-appconfig
```

Default account: `devstoreaccount1`
Default endpoint: `http://localhost:4577/devstoreaccount1-appconfig`

## Connection String

The App Configuration SDK expects an HTTPS endpoint. Use the forced-HTTP pattern below for local development:

=== "Java"

    ```java
    import com.azure.data.appconfiguration.ConfigurationClientBuilder;
    import com.azure.core.http.policy.HttpPipelinePolicy;
    import com.azure.core.http.HttpPipelineCallContext;
    import com.azure.core.http.HttpPipelineNextPolicy;
    import com.azure.core.http.HttpResponse;
    import com.azure.core.util.Context;
    import reactor.core.publisher.Mono;
    import java.net.URL;

    // Rewrite https → http for local emulator
    static class ForceHttpPolicy implements HttpPipelinePolicy {
        @Override
        public Mono<HttpResponse> process(HttpPipelineCallContext ctx, HttpPipelineNextPolicy next) {
            try {
                URL url = new URL(ctx.getHttpRequest().getUrl().toString());
                ctx.getHttpRequest().setUrl(new URL("http", url.getHost(), url.getPort(), url.getFile()).toString());
            } catch (Exception ignored) {}
            return next.process();
        }
    }

    String account  = "devstoreaccount1";
    String endpoint = "https://localhost:4577/" + account + "-appconfig";
    String connStr  = "Endpoint=" + endpoint + ";Id=" + account + ";Secret=placeholder";

    ConfigurationClient client = new ConfigurationClientBuilder()
            .connectionString(connStr)
            .addPolicy(new ForceHttpPolicy())
            .buildClient();
    ```

=== "Python"

    ```python
    from azure.appconfiguration import AzureAppConfigurationClient
    from azure.core.pipeline.transport import RequestsTransport

    class ForceHttpTransport(RequestsTransport):
        def send(self, request, **kwargs):
            request.url = request.url.replace("https://", "http://", 1)
            return super().send(request, **kwargs)

    account  = "devstoreaccount1"
    endpoint = f"https://localhost:4577/{account}-appconfig"
    conn_str = f"Endpoint={endpoint};Id={account};Secret=placeholder"

    client = AzureAppConfigurationClient.from_connection_string(
        conn_str, transport=ForceHttpTransport()
    )
    ```

=== "JavaScript / TypeScript"

    ```typescript
    import { AppConfigurationClient } from "@azure/app-configuration";

    const account  = "devstoreaccount1";
    const endpoint = `https://localhost:4577/${account}-appconfig`;
    const connStr  = `Endpoint=${endpoint};Id=${account};Secret=placeholder`;

    const client = new AppConfigurationClient(connStr);
    ```

---

## Key-Values

### Set a key-value

=== "Java"

    ```java
    client.setConfigurationSetting("my-key", null, "my-value");
    ```

=== "Python"

    ```python
    from azure.appconfiguration import ConfigurationSetting
    client.set_configuration_setting(ConfigurationSetting(key="my-key", value="my-value"))
    ```

### Get a key-value

=== "Java"

    ```java
    ConfigurationSetting setting = client.getConfigurationSetting("my-key", null);
    System.out.println(setting.getValue()); // "my-value"
    ```

=== "Python"

    ```python
    setting = client.get_configuration_setting("my-key")
    print(setting.value)  # "my-value"
    ```

### Delete a key-value

=== "Java"

    ```java
    client.deleteConfigurationSetting("my-key", null);
    ```

=== "Python"

    ```python
    client.delete_configuration_setting("my-key")
    ```

### List key-values

=== "Java"

    ```java
    client.listConfigurationSettings(new SettingSelector().setKeyFilter("app/*"))
          .forEach(s -> System.out.println(s.getKey() + " = " + s.getValue()));
    ```

=== "Python"

    ```python
    for s in client.list_configuration_settings(key_filter="app/*"):
        print(f"{s.key} = {s.value}")
    ```

---

## Labels

Labels let you maintain environment-specific variants of the same key:

=== "Java"

    ```java
    client.setConfigurationSetting(
        new ConfigurationSetting().setKey("timeout").setValue("30").setLabel("prod"));
    client.setConfigurationSetting(
        new ConfigurationSetting().setKey("timeout").setValue("5").setLabel("dev"));

    // Fetch by label
    String prodVal = client.getConfigurationSetting("timeout", "prod").getValue(); // "30"
    String devVal  = client.getConfigurationSetting("timeout", "dev").getValue();  // "5"
    ```

=== "Python"

    ```python
    client.set_configuration_setting(ConfigurationSetting(key="timeout", value="30", label="prod"))
    client.set_configuration_setting(ConfigurationSetting(key="timeout", value="5",  label="dev"))

    prod = client.get_configuration_setting("timeout", label_filter="prod").value  # "30"
    dev  = client.get_configuration_setting("timeout", label_filter="dev").value   # "5"
    ```

---

## Feature Flags

=== "Java"

    ```java
    // Enable a flag
    client.setConfigurationSetting(new FeatureFlagConfigurationSetting("dark-mode", true));

    // Check the flag
    ConfigurationSetting s = client.getConfigurationSetting(
        ".appconfig.featureflag/dark-mode", null);
    boolean enabled = ((FeatureFlagConfigurationSetting) s).isEnabled();
    ```

=== "Python"

    ```python
    from azure.appconfiguration import FeatureFlagConfigurationSetting

    client.set_configuration_setting(FeatureFlagConfigurationSetting("dark-mode", enabled=True))

    flag = client.get_configuration_setting(".appconfig.featureflag/dark-mode")
    print(flag.enabled)  # True
    ```

---

## Snapshots

Snapshots capture a frozen, point-in-time copy of filtered key-values. They are immutable after creation: changes to live key-values do not affect an existing snapshot.

### Create a snapshot

=== "Java"

    ```java
    ConfigurationSnapshot snapshot = new ConfigurationSnapshot(
        List.of(new ConfigurationSettingsFilter("app/*").setLabel("prod"))
    );
    ConfigurationSnapshot created = client
        .beginCreateSnapshot("release-1.0", snapshot, null)
        .getFinalResult();
    ```

=== "Python"

    ```python
    from azure.appconfiguration import ConfigurationSettingsFilter

    created = client.begin_create_snapshot(
        name="release-1.0",
        filters=[ConfigurationSettingsFilter(key="app/*", label="prod")],
    ).result()
    ```

### Read from a snapshot

=== "Java"

    ```java
    client.listConfigurationSettingsForSnapshot("release-1.0")
          .forEach(s -> System.out.println(s.getKey() + " = " + s.getValue()));
    ```

=== "Python"

    ```python
    for s in client.list_configuration_settings(snapshot_name="release-1.0"):
        print(f"{s.key} = {s.value}")
    ```

### Archive and recover

=== "Java"

    ```java
    client.archiveSnapshot("release-1.0");   // status → archived
    client.recoverSnapshot("release-1.0");   // status → ready
    ```

=== "Python"

    ```python
    client.archive_snapshot("release-1.0")
    client.recover_snapshot("release-1.0")
    ```

### Composition types

| Type | Behaviour |
|---|---|
| `key` (default) | One entry per key; last matching filter wins when keys overlap |
| `key_label` | One entry per (key, label) pair; no deduplication |

=== "Java"

    ```java
    new ConfigurationSnapshot(filters)
        .setSnapshotComposition(SnapshotComposition.KEY_LABEL);
    ```

=== "Python"

    ```python
    from azure.appconfiguration import SnapshotComposition

    client.begin_create_snapshot(
        name="all-envs",
        filters=[ConfigurationSettingsFilter(key="app/*")],
        composition_type=SnapshotComposition.KEY_LABEL,
    ).result()
    ```

---

## REST API Reference

All endpoints sit under `/{accountName}-appconfig/` with an `api-version` query parameter (e.g. `?api-version=2023-11-01`).

### Key-Values

| Method | Path | Description |
|---|---|---|
| `GET` / `HEAD` | `/kv` | List key-values (supports `key`, `label` filters) |
| `GET` / `HEAD` | `/kv/{key}` | Get a key-value |
| `PUT` | `/kv/{key}` | Set a key-value |
| `DELETE` | `/kv/{key}` | Delete a key-value |

### Keys & Labels

| Method | Path | Description |
|---|---|---|
| `GET` / `HEAD` | `/keys` | List distinct key names |
| `GET` / `HEAD` | `/labels` | List distinct labels |

### Revisions

| Method | Path | Description |
|---|---|---|
| `GET` / `HEAD` | `/revisions` | List revision history (supports `key`, `label` filters) |

### Locks

| Method | Path | Description |
|---|---|---|
| `PUT` | `/locks/{key}` | Lock a key-value (prevents modification) |
| `DELETE` | `/locks/{key}` | Unlock a key-value |

### Snapshots

| Method | Path | Description |
|---|---|---|
| `GET` / `HEAD` | `/snapshots` | List snapshots (supports `name` filter) |
| `GET` / `HEAD` | `/snapshots/{name}` | Get a snapshot |
| `PUT` | `/snapshots/{name}` | Create a snapshot |
| `PATCH` | `/snapshots/{name}` | Archive or recover a snapshot |
| `GET` | `/kv?snapshot={name}` | List frozen key-values from a snapshot |

### Operations (LRO polling)

| Method | Path | Description |
|---|---|---|
| `GET` | `/operations?snapshot={name}` | Poll snapshot creation status (always returns `Succeeded`) |

---

## Conditional Operations (ETags)

Every key-value response includes an `ETag` header. Use `If-Match` for optimistic concurrency:

```bash
# Conditional update: only succeeds if ETag matches
curl -X PUT "http://localhost:4577/devstoreaccount1-appconfig/kv/my-key" \
  -H "If-Match: \"<etag>\"" \
  -H "Content-Type: application/json" \
  -d '{"value": "new-value"}'
```

A mismatch returns **412 Precondition Failed**. A locked key returns **423 Locked**.

---

## Storage Configuration

```yaml
floci-az:
  storage:
    services:
      app-config:
        # mode: persistent   # override global storage mode
        flush-interval-ms: 5000

  services:
    app-config:
      enabled: true
```

| Environment Variable | Default | Description |
|---|---|---|
| `FLOCI_AZ_SERVICES_APP_CONFIG_ENABLED` | `true` | Enable/disable the service |
| `FLOCI_AZ_STORAGE_SERVICES_APP_CONFIG_MODE` | _(global)_ | Per-service storage mode |
