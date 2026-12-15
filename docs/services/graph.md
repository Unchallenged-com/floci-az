# Microsoft Graph

A narrow slice of Microsoft Graph at `/v1.0/...`, added alongside
[Entra ID phase 2](entra.md) ([#120](https://github.com/floci-io/floci-az/issues/120)): service
principal discovery (used by the azurerm provider), reading and disabling a service principal, creating and
deleting groups, managing their membership, creating, reading, updating and deleting users, revoking their
sessions, the signed-in user's `/me`, and applications with their secrets and certificates; not a general-purpose
Graph emulator. Directory data (users, groups, membership) is shared with
[Microsoft Entra ID](entra.md): a token's `oid` claim and a Graph lookup resolve to the same
directory identity, and the [dev seed](entra.md#default-tenant--dev-credentials) (dev user + dev
group) is available here too.

A request acts in the directory of the tenant its Bearer token was issued in (`tid`, read from the
token; verifying the token is not this page's concern): each tenant the emulator holds, the default one
and those configured under [`tenants`](arm.md#configuration), has its own directory, the one Entra's
token endpoint signs its users in from ([Tenants](entra.md#tenants)). A request without a token, or
whose token names a tenant the emulator does not hold, acts in the default tenant's directory. Below,
"the tenant" is the request's.

## Endpoints

| Path | Purpose |
|---|---|
| `GET /v1.0/servicePrincipals?$filter=appId eq '{id}'` | Service principal discovery (azurerm provider bootstrap) |
| `GET /v1.0/groups?$filter=id in ('id1','id2')&$expand=members` | List groups, optionally filtered and expanded |
| `POST /v1.0/groups` | Create a group: `201` with Graph's default group properties |
| `DELETE /v1.0/groups/{id}` | Delete a group |
| `GET /v1.0/users?$filter=mail eq '{address}'` | List users, optionally filtered |
| `POST /v1.0/users` | Create a user: `201` with Graph's default user properties |
| `GET /v1.0/users/{id}` | One user, by object id or userPrincipalName, with `$select` for other properties |
| `PATCH /v1.0/users/{id}` | Update a user (`accountEnabled`, `passwordProfile` and the rest): `204` |
| `DELETE /v1.0/users/{id}` | Delete a user, by object id or userPrincipalName |
| `POST /v1.0/users/{id}/revokeSignInSessions` | Revoke the user's refresh tokens: `200`, `{"value": true}` |
| `GET /v1.0/me` | The signed-in user of a delegated token, as `users/{id}` answers it |
| `POST /v1.0/me/revokeSignInSessions` | Revoke the signed-in user's refresh tokens |
| `GET /v1.0/servicePrincipals/{id}` or `servicePrincipals(appId='{id}')` | One service principal with Graph's default properties, `accountEnabled` included |
| `PATCH /v1.0/servicePrincipals/{id}` or `servicePrincipals(appId='{id}')` | Update a service principal (`accountEnabled`, `keyCredentials` and the rest): `204` |
| `POST /v1.0/servicePrincipals/{id}/addKey` or `servicePrincipals(appId='{id}')/addKey` | Add a certificate to the principal, with a proof of possession of a current one: answers the `keyCredential` |
| `POST /v1.0/servicePrincipals/{id}/removeKey` or `servicePrincipals(appId='{id}')/removeKey` | Remove one of the principal's certificates, with a proof of possession: `204` |
| `POST /v1.0/users/{id}/getMemberGroups` | Group object ids a user directly belongs to |
| `POST /v1.0/groups/{id}/members/$ref` | Add a member to a group |
| `DELETE /v1.0/groups/{id}/members/{id}/$ref` | Remove a member from a group |
| `GET /v1.0/applications` | App registrations, with `$filter=appId eq '{id}'`, `displayName eq '{name}'` or `startswith(displayName,'{prefix}')` |
| `GET /v1.0/applications(appId='{id}')` | One registration by application (client) id |
| `GET` / `PATCH` / `DELETE /v1.0/applications/{id}` | One registration by object id (`PATCH` replaces the properties it names and keeps the rest, a `null` clearing one); an appId there answers `404`, as on Graph |
| `POST /v1.0/applications` | Create a registration from the `application` object sent (`displayName` required; every writable property is stored and read back); a service principal is created with it |
| `POST /v1.0/applications/{id}/addPassword` | Add a client secret: answers the `passwordCredential` with its `secretText` once |
| `POST /v1.0/applications/{id}/removePassword` | Remove a client secret by `keyId` |
| `POST /v1.0/applications/{id}/addKey` | Add a certificate, with a proof of possession of a current one: answers the `keyCredential` |
| `POST /v1.0/applications/{id}/removeKey` | Remove a certificate by `keyId`, with a proof of possession: `204` |
| `GET /v1.0/applications/{id}/owners` | The registration's owners, typed `#microsoft.graph.user` or `#microsoft.graph.servicePrincipal` |
| `POST /v1.0/applications/{id}/owners/$ref` | Add an owner from `{"@odata.id": ".../directoryObjects/{id}"}`; a user or service principal of the tenant |
| `DELETE /v1.0/applications/{id}/owners/{id}/$ref` | Remove an owner |

`{id}` in `users/{id}` accepts either the user's object id or its userPrincipalName, as real Graph
does. Only **direct** membership is modeled: there is no nested-group transitivity.

### List groups and expand members

`GET /v1.0/groups` lists groups in the tenant's directory. `$filter` supports `eq`
and `in` with string values on `id` or `displayName`; escape an apostrophe inside a value
as two apostrophes. Add `$expand=members` to include each group's direct users, groups and
service principals. An empty group has `members: []`; members are omitted without expansion.
Only public identity fields are returned, never application credentials or internal storage fields.

```bash
curl -sG http://localhost:4577/v1.0/groups \
  --data-urlencode "\$filter=id in ('44444444-4444-4444-4444-444444444444')" \
  --data-urlencode '$expand=members'
```

The response has `@odata.context` and a `value` collection. This is a bounded subset:
compound filters, other filter operators, nested expansion, ordering and pagination are not
implemented. Unsupported filter expressions or expansions return `400 Request_BadRequest`.
The list holds the seeded groups and the groups created with `POST /v1.0/groups`.

### Create and delete groups

`POST /v1.0/groups` creates a group from the [group resource](https://learn.microsoft.com/en-us/graph/api/group-post-groups)
sent. `displayName`, `mailEnabled`, `mailNickname` and `securityEnabled` are required:

```bash
curl -s -X POST http://localhost:4577/v1.0/groups -H "Content-Type: application/json" -d '{
  "displayName": "Operations",
  "mailEnabled": false,
  "mailNickname": "operations",
  "securityEnabled": true,
  "members@odata.bind": ["https://graph.microsoft.com/v1.0/users/<user-object-id>"]
}'
```

The answer is `201 Created` with Graph's default group properties, `@odata.context`
`.../$metadata#groups/$entity`, a new object `id`, `createdDateTime` and `renewedDateTime` to the second,
and the `securityIdentifier` Entra derives from the object id (`S-1-12-1-...`). The writable properties
sent are stored (`description`, `groupTypes`, `visibility`, `isAssignableToRole` and the rest Graph
accepts on create); read-only ones such as `id`, `mail` or `securityIdentifier` are ignored.

- A missing required property answers `400 Request_BadRequest`,
  `A value is required for property '{name}' of resource 'Group'.`
- A `displayName` over 256 characters, a `mailNickname` over 64 characters or outside Graph's alias
  characters (printable ASCII without `` @ () \ [] " ; : <> , `` and space), or a flag that is
  not a boolean answers `400`, `Invalid value specified for property '{name}' of resource 'Group'.`
- `mailEnabled: true` without `"Unified"` in `groupTypes` answers `400`, as Graph does not create
  mail-enabled security or distribution groups.
- `members@odata.bind` links users, groups and service principals of the tenant, and `owners@odata.bind`
  users and service principals; each reference is a Graph URL ending in the object id
  (`.../users/{id}`, `.../directoryObjects/{id}`). At most 20 references are accepted between them, as
  in Graph; a reference to an object that is not there answers `404 Request_ResourceNotFound` and
  nothing is created.
- No owner is added implicitly. Graph adds the caller as an owner only for some delegated callers,
  which a local token does not tell apart; bind the owners you want.
- `mail` stays `null`: Microsoft 365 groups get no mailbox address here.

`DELETE /v1.0/groups/{id}` answers `204 No Content`, and `404 Request_ResourceNotFound` for a group
that is not there. The group is removed at once, together with its own member and owner links and its
membership in other groups. Graph keeps a deleted group in `deletedItems` for 30 days; this emulator
serves no `deletedItems`, so a deleted group cannot be restored.

### List and delete users

`GET /v1.0/users` lists the tenant's users with Graph's default properties: `businessPhones`,
`displayName`, `givenName`, `jobTitle`, `mail`, `mobilePhone`, `officeLocation`, `preferredLanguage`,
`surname`, `userPrincipalName` and `id`, a property the user has no value for being `null`.
`$filter` supports `eq` and `in` with string values on `id`, `displayName`, `mail` or
`userPrincipalName`, ignoring case; other filters answer `400 Request_BadRequest`.

```bash
curl -sG http://localhost:4577/v1.0/users --data-urlencode "\$filter=mail eq 'dev-user@floci-az.local'"
```

`DELETE /v1.0/users/{id}` takes the object id or the userPrincipalName and answers `204 No Content`,
or `404 Request_ResourceNotFound` for a user that is not there. The user is removed at once, with its
group memberships and its ownership of groups and applications. As with groups, Graph's 30 days in
`deletedItems` are not modeled.

### Create, read and update users

`POST /v1.0/users` creates a user from the [user resource](https://learn.microsoft.com/en-us/graph/api/user-post-users?view=graph-rest-1.0)
sent. `accountEnabled`, `displayName`, `mailNickname`, `passwordProfile` (with a `password`) and
`userPrincipalName` are required:

```bash
curl -s -X POST http://localhost:4577/v1.0/users -H "Content-Type: application/json" -d '{
  "accountEnabled": true,
  "displayName": "Adele Vance",
  "mailNickname": "AdeleV",
  "userPrincipalName": "AdeleV@contoso.com",
  "passwordProfile": {"forceChangePasswordNextSignIn": true, "password": "xWwvJ]6NMw+bWH-d"}
}'
```

The answer is `201 Created`, `@odata.context` `.../$metadata#users/$entity`, a new `id` and Graph's default user
properties. The writable properties sent are stored; read-only ones (`id`, `createdDateTime`,
`signInSessionsValidFromDateTime` and the like) are ignored. The password is stored as a salted hash, never
answered, and is what [`validate-user-credentials`](entra.md#user-credential-validation) checks a password grant
against.

- A missing required property answers `400 Request_BadRequest`,
  `A value is required for property '{name}' of resource 'User'.`; a `passwordProfile` without a `password`, a
  flag that is not a boolean, a `displayName` over 256 characters or a `mailNickname` over 64 or outside the alias
  characters answer `Invalid value specified for property '{name}' of resource 'User'.`
- A `userPrincipalName` outside Entra's [username policy](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-sspr-policy#username-policies)
  (`A-Z a-z 0-9 ' . - _ ! # ^ ~` before a single `@`, no period just before it, at most 64 characters before
  it, 48 after and 113 in all) answers `Property userPrincipalName is invalid.`
- A password outside Entra's [password policy](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-sspr-policy#microsoft-entra-password-policies)
  (8 to 256 of its characters, from three of lowercase, uppercase, digits and symbols) answers
  `The specified password does not comply with password complexity requirements. Please provide a different password.`
- A `userPrincipalName` another user has, ignoring case, answers `400 Request_BadRequest`,
  `Another object with the same value for property userPrincipalName already exists.`, with an `ObjectConflict`
  detail.
- The domain of a `userPrincipalName` is not checked against the tenant's verified domains, which this
  emulator does not model; banned passwords and the user's name inside the password are not checked either.

`GET /v1.0/users/{id}` answers the default properties, and with `$select=accountEnabled,signInSessionsValidFromDateTime`
the properties named, `@odata.context` `.../$metadata#users(accountEnabled,signInSessionsValidFromDateTime)/$entity`.
`passwordProfile` is always `null`, and an account without `accountEnabled` (a seeded one) is enabled.

`PATCH /v1.0/users/{id}` replaces the properties it names and keeps the rest, a `null` clearing one, and answers
`204 No Content`; the checks above apply to the values it sends, and `displayName` cannot be cleared. A
`passwordProfile` is merged into the stored one: `{"forceChangePasswordNextSignIn": true}` keeps the password,
and a `password` resets it. A changed `userPrincipalName` finds the user from then on, and the old one no longer
does. With [`validate-user-credentials`](entra.md#user-credential-validation), `accountEnabled: false` refuses the
user's password grants (`AADSTS50057`) and refresh tokens until it is set back to `true`. An admin password reset
does not revoke refresh tokens: Microsoft documents that only for resets made in its admin portals; revoke them with
`revokeSignInSessions`.

### `revokeSignInSessions`

`POST /v1.0/users/{id}/revokeSignInSessions` sets the user's `signInSessionsValidFromDateTime` to now and answers,
as the [reference](https://learn.microsoft.com/en-us/graph/api/user-revokesigninsessions?view=graph-rest-1.0) shows:

```json
{
  "@odata.context": "https://graph.microsoft.com/v1.0/$metadata#Edm.Boolean",
  "value": true
}
```

With [`validate-user-credentials`](entra.md#user-credential-validation), a refresh token from a sign-in before that
time, renewed or not, is refused with `400 invalid_grant`, `AADSTS50173`; the user signs in again for a new one.
Access tokens already issued stay valid until they expire, as on Entra. Microsoft's few minutes of delay are not
modeled: the revocation is immediate.

### `/me`

`GET /v1.0/me` and `POST /v1.0/me/revokeSignInSessions` act on the user whose object id the bearer token carries
(`oid`), as `users/{id}` and `users/{id}/revokeSignInSessions` do, `$select` included. `/me` needs a signed-in
user, as the [reference](https://learn.microsoft.com/en-us/graph/api/user-get?view=graph-rest-1.0) notes: an
application's token answers `400 BadRequest`, `/me request is only valid with delegated authentication flow.`, and a
request without a token `401 InvalidAuthenticationToken`, `Access token is empty.` The token's signature is not
checked here; that is `strict-tokens`' part. A token naming a user who is not in the directory answers
`404 Request_ResourceNotFound`.

### Read a service principal

`GET /v1.0/servicePrincipals/{id}` and `GET /v1.0/servicePrincipals(appId='{appId}')` answer the principal with
Graph's [default properties](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-get?view=graph-rest-1.0)
in the order Graph answers them, `@odata.context` `.../$metadata#servicePrincipals/$entity`: `accountEnabled`
(`true` unless it was disabled), `appDisplayName`, `appOwnerOrganizationId` and `signInAudience` from the
application of the same `appId` in the tenant, `servicePrincipalNames` holding the `appId`,
`servicePrincipalType` `Application`, and the properties the principal does not have as `null` or `[]`. Properties
written with `PATCH` are read back. A `$select` answers the properties it names
(`.../$metadata#servicePrincipals(id,appId,keyCredentials)/$entity`). A principal that is not there answers
`404 Request_ResourceNotFound`.

### Update a service principal

`PATCH /v1.0/servicePrincipals/{id}` and `PATCH /v1.0/servicePrincipals(appId='{appId}')` replace the properties
the [update reference](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-update?view=graph-rest-1.0)
lists and answer `204 No Content`; `404 Request_ResourceNotFound` for a principal that is not there. `id`, `appId`
and `passwordCredentials` are refused with `400`, and `accountEnabled` must be a boolean. With
[`validate-client-credentials`](entra.md#client-credential-validation), the application of a principal with
`accountEnabled: false` gets no token, whatever the grant: `400 unauthorized_client`,
`AADSTS7000112: Application '{appId}'({displayName}) is disabled.` Its tokens already issued stay valid until they
expire.

### `getMemberGroups`

```bash
curl -s -X POST http://localhost:4577/v1.0/users/dev-user@floci-az.local/getMemberGroups \
  -H "Content-Type: application/json" \
  -d '{"securityEnabledOnly": false}'
```

```json
{
  "@odata.context": "https://graph.microsoft.com/v1.0/$metadata#Collection(Edm.String)",
  "value": ["44444444-4444-4444-4444-444444444444"]
}
```

`securityEnabledOnly: true` filters the result to groups with `securityEnabled: true` (the seeded
dev group is security-enabled). A user id/UPN that does not resolve to a directory user returns
`404 Request_ResourceNotFound`.

### `members/$ref`

The request body's `@odata.id` points at *real* Graph
(`https://graph.microsoft.com/v1.0/directoryObjects/{id}`): the emulator parses the trailing id
rather than validating the host, since that URL shape is what SDKs/tools send regardless of which
Graph endpoint they're pointed at:

```bash
curl -s -X POST http://localhost:4577/v1.0/groups/44444444-4444-4444-4444-444444444444/members/\$ref \
  -H "Content-Type: application/json" \
  -d '{"@odata.id": "https://graph.microsoft.com/v1.0/directoryObjects/<member-object-id>"}'

curl -s -X DELETE \
  http://localhost:4577/v1.0/groups/44444444-4444-4444-4444-444444444444/members/<member-object-id>/\$ref
```

Both return `204 No Content` on success; a group id that doesn't exist returns
`404 Request_ResourceNotFound`.

## Configuration

```yaml
floci-az:
  services:
    graph:
      enabled: true   # Microsoft Graph slice at /v1.0/...
```

| Setting | Env var | Default |
|---|---|---|
| `enabled` | `FLOCI_AZ_SERVICES_GRAPH_ENABLED` | `true` |

### Applications and client secrets

```bash
# Register an app and mint a secret for it
APP=$(curl -s -X POST http://localhost:4577/v1.0/applications -H "Content-Type: application/json" \
  -d '{"displayName": "my-connector"}')
OBJECT_ID=$(echo "$APP" | jq -r .id)
curl -s -X POST "http://localhost:4577/v1.0/applications/$OBJECT_ID/addPassword" -H "Content-Type: application/json" \
  -d '{"passwordCredential": {"displayName": "ci", "endDateTime": "2030-01-01T00:00:00Z"}}' | jq .
# Read it back: passwordCredentials carry keyId, hint, startDateTime and endDateTime, never the secret
curl -s "http://localhost:4577/v1.0/applications(appId='$(echo "$APP" | jq -r .appId)')" | jq .passwordCredentials
```

The seeded dev app (`11111111-1111-1111-1111-111111111111`) is listed with its seeded secret, whose
`startDateTime` and `endDateTime` are null because the seed has no dates. The token endpoint issues
tokens for any registered app id; with `validate-client-credentials: true` it checks the secret and its
dates, refusing one past its `endDateTime` with `AADSTS7000222` and one before its `startDateTime` with
`AADSTS7000215` (see [Entra](entra.md)). Service-principal discovery answers the stored principal's
object id, the same value the app's tokens carry as `oid`. A supplied `passwordCredential` field must be
valid (an object, string dates in order, a string `displayName`); defaults stand in for omitted fields
only, and a `PATCH` `displayName` must be a non-empty string. A path segment after an action
(`.../removePassword/extra`) answers `400` without touching credentials. On create, the principal the
caller's token names (`oid`, when it is a user or service principal of the tenant) becomes the first owner,
as Graph makes the signed-in principal one, and each `directoryObjects/{id}` reference the body binds with
`owners@odata.bind` becomes an owner after it: a user or service principal of the tenant, each once, with
`404` and nothing registered when a reference names neither. The binding is not a property, so it is not
stored and not read back. A client that then sets its own owners, as the Terraform `azuread_application`
resource does when it binds the caller and its configured owners and drops the caller it did not configure,
removes it the same way.

### Application certificates

An application's certificates are its `keyCredentials`, written with the application (`POST`, `PATCH`) or added
and removed one at a time with `addKey` and `removeKey`. A
[keyCredential](https://learn.microsoft.com/en-us/graph/api/resources/keycredential?view=graph-rest-1.0) needs its
`type`, `usage` and `key`, the certificate's DER in base64; of an `AsymmetricX509Cert` or `X509CertAndPassword` the
key must be an X.509 certificate. What it leaves out Graph derives from the certificate:

- `customKeyIdentifier`: the certificate's SHA-1 thumbprint, in upper-case hex;
- `displayName`: its subject, as `O=Internet Widgits Pty Ltd, S=Some-State, C=AU`, shortened to 90 characters;
- `startDateTime`: its `notBefore`; `endDateTime`: a year after the start, as
  [adding a certificate](https://learn.microsoft.com/en-us/graph/applications-how-to-add-certificate) documents;
- `keyId`: a new GUID.

A read answers `key` as `null`, except to a `$select` naming `keyCredentials` on one application
(`GET /v1.0/applications/{id}?$select=keyCredentials`); a `$select` on one application answers the properties it
names. A `PATCH` replaces the collection: a credential sent back as it was read, without its `key`, keeps the stored
one with the same `keyId`, as a client that appends to the collection sends it; one without a `key` and with no
stored `keyId` answers `400 Request_BadRequest`.

`POST /v1.0/applications/{id}/addKey` takes a `keyCredential` (an `AsymmetricX509Cert` used to `Verify`, or an
`X509CertAndPassword` used to `Sign` with its `passwordCredential.secretText`, which is not kept) and a `proof`;
`POST /v1.0/applications/{id}/removeKey` a `keyId` and a `proof`. The
[proof of possession](https://learn.microsoft.com/en-us/graph/application-rollkey-prooftoken) is a JWT signed with
the key of one of the application's `AsymmetricX509Cert` certificates valid now, with `aud`
`00000002-0000-0000-c000-000000000000`, `iss` the application's object id, and `nbf` and `exp` around now (five
minutes of clock skew). An application without a valid certificate cannot use either action, as documented; add the
first one with `PATCH`. `addKey` answers `200` with the new `keyCredential` (`@odata.context`
`.../$metadata#microsoft.graph.keyCredential`), `removeKey` `204`, and a `keyId` that is not there `404`. A proof
that is missing, malformed or signed by no current certificate answers `401 Authentication_MissingOrMalformed`, the
code Graph documents for a malformed proof.

With [`validate-client-credentials`](entra.md#client-credential-validation), the token endpoint checks a
`client_assertion` against these certificates, so a certificate removed here is refused at the next token request.

### Service principal certificates

A service principal has its own `keyCredentials`, apart from its application's, written with `PATCH` on the
principal and added and removed with
[`addKey`](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-addkey?view=graph-rest-1.0) and
[`removeKey`](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-removekey?view=graph-rest-1.0), by
`servicePrincipals/{id}` or `servicePrincipals(appId='{appId}')`. They are stored, derived and answered as an
application's certificates are: `key` only to a `$select` naming `keyCredentials`
([get servicePrincipal](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-get?view=graph-rest-1.0)).
The proof of possession is signed with one of the principal's own valid certificates, its `iss` the principal's
object id; the application's certificates prove nothing for it. The token endpoint does not read a principal's
certificates: a `client_assertion` is checked against its application's only.

## Out of scope

Full Graph CRUD beyond the slice above (service principals beyond discovery, reading and update, reading and
updating one group and listing its owners, `deletedItems`, the `beta` endpoint
the azuread Terraform provider uses, directory roles, conditional access, API permissions and
`requiredResourceAccess`, federated identity credentials) remains open
([#23](https://github.com/floci-io/floci-az/issues/23)).
