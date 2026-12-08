"""default-encryption-configuration-steady-across-property-value-round-trip."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "default-encryption-configuration-steady-across-property-value-round-trip"
GROUP = "account-configuration"
SERVICES = ["iotsitewise"]

_UUID = re.compile(r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")
_READING = 21.25
_ENCRYPTION_TYPES = {"SITEWISE_DEFAULT_ENCRYPTION", "KMS_BASED_ENCRYPTION"}
_KEY_ARN = re.compile(r"^arn:aws[a-z-]*:kms:[a-z0-9-]+:\d{12}:key/[A-Za-z0-9-]+$")


def _wait_budget(ctx, cap_s: float) -> float:
    """Seconds a wait may take: ``cap_s``, cut to what the runner leaves, never under 10 s."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(10.0, min(cap_s, left - 30.0))


def _poll(ctx, read, ready, what: str, cap_s: float = 120.0):
    """``read()`` until ``ready(result)``; fails naming ``what`` and the last answer."""
    deadline = time.monotonic() + _wait_budget(ctx, cap_s)
    delay = 1.0
    while True:
        last = read()
        if ready(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen in time; last answer {last!r}")
        time.sleep(delay)
        delay = min(2.0, delay * 1.5)


def _gone(read) -> bool:
    """True once ``read()`` answers ResourceNotFoundException."""
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _delete_and_wait(ctx, delete, read, what: str) -> None:
    """Delete one resource and wait until reading it answers not-found."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _poll(ctx, lambda: _gone(read), bool, f"{what} deletion", cap_s=50.0)


def _encryption_view(answer: dict) -> dict:
    return {k: answer.get(k) for k in ("encryptionType", "kmsKeyArn", "configurationStatus")}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """The default encryption configuration names a type, a key only for KMS encryption and an
    ACTIVE state, and it is unchanged after a property value is written and read back.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_DescribeDefaultEncryptionConfiguration.html
    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/userguide/key-management.html
    """
    sw = ctx.client("iotsitewise")

    before = sw.describe_default_encryption_configuration()
    kind = before.get("encryptionType")
    assert kind in _ENCRYPTION_TYPES, f"encryptionType {kind!r} is not one of {sorted(_ENCRYPTION_TYPES)!r}"
    # A key is named exactly when data is encrypted with a customer managed KMS key.
    assert ("kmsKeyArn" in before) == (kind == "KMS_BASED_ENCRYPTION"), (
        f"encryptionType {kind!r} with kmsKeyArn present: {'kmsKeyArn' in before}"
    )
    assert "kmsKeyArn" not in before or _KEY_ARN.match(before["kmsKeyArn"]), (
        "kmsKeyArn is not a KMS key ARN in shape"
    )
    status = before.get("configurationStatus", {})
    assert status.get("state") == "ACTIVE", f"configurationStatus.state is {status.get('state')!r}"
    assert "error" not in status, f"an ACTIVE configuration carries error details {status.get('error')!r}"

    model_name = ctx.unique_name("sim2real-enc-model-")
    model = sw.create_asset_model(
        assetModelName=model_name,
        assetModelProperties=[
            {"name": "reading", "dataType": "DOUBLE", "unit": "C", "type": {"measurement": {}}}
        ],
        tags={"sim2real": CHECK},
    )
    model_id = model["assetModelId"]
    ctx.on_cleanup(lambda mid=model_id: _delete_and_wait(
        ctx,
        lambda: sw.delete_asset_model(assetModelId=mid),
        lambda: sw.describe_asset_model(assetModelId=mid),
        "asset model",
    ))
    assert _UUID.match(model_id), f"assetModelId {model_id!r} is not a UUID"
    assert model["assetModelArn"].endswith(f":asset-model/{model_id}"), (
        f"assetModelArn does not end with the asset model id: shape {model['assetModelArn'].split(':')[:3]!r}"
    )

    described_model = _poll(
        ctx,
        lambda: sw.describe_asset_model(assetModelId=model_id),
        lambda r: r["assetModelStatus"]["state"] == "ACTIVE",
        "asset model activation",
    )
    props = {p["name"]: p for p in described_model["assetModelProperties"]}
    assert set(props) == {"reading"}, f"asset model properties are {sorted(props)!r}"
    property_id = props["reading"]["id"]
    assert _UUID.match(property_id), f"property id {property_id!r} is not a UUID"

    asset = sw.create_asset(
        assetName=ctx.unique_name("sim2real-enc-asset-"),
        assetModelId=model_id,
        tags={"sim2real": CHECK},
    )
    asset_id = asset["assetId"]
    ctx.on_cleanup(lambda aid=asset_id: _delete_and_wait(
        ctx,
        lambda: sw.delete_asset(assetId=aid),
        lambda: sw.describe_asset(assetId=aid),
        "asset",
    ))
    assert _UUID.match(asset_id), f"assetId {asset_id!r} is not a UUID"

    _poll(
        ctx,
        lambda: sw.describe_asset(assetId=asset_id),
        lambda r: r["assetStatus"]["state"] == "ACTIVE",
        "asset activation",
    )

    stamp = int(time.time()) - 60
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "reading",
        "assetId": asset_id,
        "propertyId": property_id,
        "propertyValues": [{
            "value": {"doubleValue": _READING},
            "timestamp": {"timeInSeconds": stamp, "offsetInNanos": 0},
            "quality": "GOOD",
        }],
    }])
    assert put["errorEntries"] == [], f"the write was refused per entry: {put['errorEntries']!r}"

    def _latest():
        try:
            return sw.get_asset_property_value(assetId=asset_id, propertyId=property_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return {}
            raise

    latest = _poll(ctx, _latest, lambda r: "propertyValue" in r, "the written value becoming readable")
    value = latest["propertyValue"]
    assert value["value"] == {"doubleValue": _READING}, f"read back value {value['value']!r}"
    assert value["timestamp"]["timeInSeconds"] == stamp, (
        f"read back timestamp {value['timestamp']!r}, expected timeInSeconds {stamp}"
    )
    assert value.get("quality") == "GOOD", f"read back quality {value.get('quality')!r}"

    after = sw.describe_default_encryption_configuration()
    assert _encryption_view(after) == _encryption_view(before), (
        f"the configuration changed from {_encryption_view(before)!r} to {_encryption_view(after)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
