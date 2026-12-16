"""The App Configuration SDK against an emulator started with parity-overrides.strict-app-config-keys.

A store's connection strings sign as Azure accepts them, a read-only one cannot write, and an Entra token for the
audience the SDK asks for is served. Each request is recorded as the SDK sent it, so a refusal shows what was signed.
"""
import os
import time
import uuid

import pytest
import requests
from azure.appconfiguration import AzureAppConfigurationClient, ConfigurationSetting
from azure.core.credentials import AccessToken, TokenCredential
from azure.core.exceptions import HttpResponseError
from azure.core.pipeline.transport import RequestsTransport

EMULATOR_BASE = os.environ.get("FLOCI_AZ_ENDPOINT", "http://localhost:4577")
SUBSCRIPTION = "00000000-0000-0000-0000-000000000001"
TENANT = "00000000-0000-0000-0000-000000000002"
CLIENT_ID = "11111111-1111-1111-1111-111111111111"
CLIENT_SECRET = "floci-az-dev-secret"

pytestmark = pytest.mark.strict_app_config_keys


def floci_token(scope):
    response = requests.post(
        f"{EMULATOR_BASE}/{TENANT}/oauth2/v2.0/token",
        data={"grant_type": "client_credentials", "client_id": CLIENT_ID,
              "client_secret": CLIENT_SECRET, "scope": scope},
        timeout=30,
    )
    response.raise_for_status()
    return response.json()["access_token"]


class RecordingTransport(RequestsTransport):
    """Records each request as it leaves the SDK, signed or carrying its token, then sends it over plain HTTP: the
    SDK needs an https:// endpoint."""

    def __init__(self, sent, **kwargs):
        super().__init__(**kwargs)
        self.sent = sent

    def send(self, request, **kwargs):
        authorization = request.headers.get("Authorization", "")
        if authorization.startswith("Bearer "):
            authorization = "Bearer <token>"
        elif "Signature=" in authorization:
            authorization = authorization.split("Signature=")[0] + "Signature=<signature>"
        self.sent.append(f"{request.method} {request.url} Host={request.headers.get('Host')} "
                         f"x-ms-date={request.headers.get('x-ms-date')} "
                         f"Authorization={authorization}")
        request.url = request.url.replace("https://", "http://", 1)
        return super().send(request, **kwargs)


class FlociCredential(TokenCredential):
    """A token from floci-az's Entra for the scopes the SDK asks for, which it records."""

    def __init__(self, scopes):
        self.scopes = scopes

    def get_token(self, *scopes, **kwargs):
        self.scopes.extend(scopes)
        return AccessToken(floci_token(scopes[0]), int(time.time()) + 3600)


@pytest.fixture(scope="module")
def store():
    arm_token = floci_token("https://management.azure.com/.default")
    headers = {"Authorization": f"Bearer {arm_token}"}
    group = f"{EMULATOR_BASE}/subscriptions/{SUBSCRIPTION}/resourceGroups/strict-sdk-rg"
    requests.put(f"{group}?api-version=2021-04-01", json={"location": "eastus"}, headers=headers,
                 timeout=30).raise_for_status()
    name = "strictpy" + uuid.uuid4().hex[:10]
    store_id = f"{group}/providers/Microsoft.AppConfiguration/configurationStores/{name}"
    requests.put(f"{store_id}?api-version=2024-06-01", json={"location": "eastus", "sku": {"name": "standard"}},
                 headers=headers, timeout=30).raise_for_status()
    keys = requests.post(f"{store_id}/listKeys?api-version=2024-06-01", headers=headers,
                         timeout=30).json()["value"]
    unsigned = requests.get(f"{EMULATOR_BASE}/{name}-appconfig/kv?api-version=2023-11-01", timeout=30)
    if unsigned.status_code != 401:
        pytest.skip(f"strict-app-config-keys is off: an unsigned request answered {unsigned.status_code}")
    return name, keys


def https(connection_string):
    return connection_string.replace("Endpoint=http://", "Endpoint=https://", 1)


def client_for(key, sent):
    return AzureAppConfigurationClient.from_connection_string(
        https(key["connectionString"]), transport=RecordingTransport(sent))


def test_read_write_connection_string_sets_and_gets(store):
    _, keys = store
    sent = []
    try:
        client_for(keys[0], sent).set_configuration_setting(ConfigurationSetting(key="color", value="blue"))
        assert client_for(keys[1], sent).get_configuration_setting(key="color").value == "blue"
    finally:
        print("[appconfig-strict] read-write requests:", sent)


def test_read_only_connection_string_reads_but_cannot_write(store):
    _, keys = store
    sent = []
    client_for(keys[0], sent).set_configuration_setting(ConfigurationSetting(key="shape", value="round"))
    read_only = client_for(keys[2], sent)
    try:
        assert read_only.get_configuration_setting(key="shape").value == "round"
        with pytest.raises(HttpResponseError) as refused:
            read_only.set_configuration_setting(ConfigurationSetting(key="shape", value="square"))
        assert refused.value.status_code == 403
    finally:
        print("[appconfig-strict] read-only requests:", sent)


def test_connection_string_with_another_secret_is_unauthorized(store):
    _, keys = store
    sent = []
    forged = dict(keys[0])
    forged["connectionString"] = keys[0]["connectionString"].replace(keys[0]["value"], "A" * 43 + "=")
    with pytest.raises(HttpResponseError) as refused:
        client_for(forged, sent).get_configuration_setting(key="color")
    assert refused.value.status_code == 401
    assert refused.value.response.headers["WWW-Authenticate"] == \
        'HMAC-SHA256 error="invalid_token" error_description="Invalid Signature", Bearer'


def test_entra_token_for_the_sdks_audience_is_served(store):
    name, _ = store
    sent, scopes = [], []
    base_url = EMULATOR_BASE.replace("http://", "https://", 1) + f"/{name}-appconfig"
    client = AzureAppConfigurationClient(base_url, FlociCredential(scopes), transport=RecordingTransport(sent))
    try:
        client.set_configuration_setting(ConfigurationSetting(key="entra", value="yes"))
        assert client.get_configuration_setting(key="entra").value == "yes"
    finally:
        print("[appconfig-strict] Entra scopes:", scopes, "requests:", sent)
