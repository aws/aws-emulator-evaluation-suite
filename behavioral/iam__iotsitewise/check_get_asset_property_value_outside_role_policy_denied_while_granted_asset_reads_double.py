"""get-asset-property-value-outside-role-policy-denied-while-granted-asset-reads-double."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-asset-property-value-outside-role-policy-denied-while-granted-asset-reads-double"
GROUP = "read-authorization"
SERVICES = ["iam", "iotsitewise"]

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_READ = "iotsitewise:GetAssetPropertyValue"
_SETTLING = {"AccessDeniedException", "UnrecognizedClientException"}


def _settle(ctx, label: str, read, done, limit_s: float = 240.0):
    """Poll ``read()`` until ``done(value)``; raise with the last value once the bound passes."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(limit_s, left - 60.0))
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: condition not reached, last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 2.0)


def _until_absent(describe, what: str, deadline: float) -> None:
    """Return once ``describe()`` answers ResourceNotFoundException; raise on anything else."""
    while True:
        try:
            describe()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still readable when the teardown bound ran out")
        time.sleep(2.0)


def _remove_asset(sw, asset_id: str) -> None:
    """Issue the asset delete; the model teardown waits until the asset is gone."""
    try:
        sw.delete_asset(assetId=asset_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _remove_model(sw, model_id: str, asset_ids) -> None:
    """Delete the model once its assets are gone, all within 40 s."""
    deadline = time.monotonic() + 40.0
    for asset_id in asset_ids:
        _until_absent(lambda a=asset_id: sw.describe_asset(assetId=a), f"asset {asset_id}", deadline)
    try:
        sw.delete_asset_model(assetModelId=model_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _remove_role(iam, role: str, policy: str) -> None:
    """Inline policy first, then the role; NoSuchEntity means that part is already gone."""
    for undo in (lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy),
                 lambda: iam.delete_role(RoleName=role)):
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _assume(ctx, sts, role_arn: str, session: str):
    """An iotsitewise client for a new session of ``role_arn``, retrying while its trust propagates."""
    delay = 2.0
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 8.0)
    return ctx.client("iotsitewise", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _read_when_allowed(client, asset_id: str, prop_id: str):
    """GetAssetPropertyValue, retried only while the role session and its policy settle."""
    delay = 2.0
    for attempt in range(10):
        try:
            return client.get_asset_property_value(assetId=asset_id, propertyId=prop_id)
        except ClientError as exc:
            # Propagating policy, or a new session's token the service does not accept yet.
            if exc.response["Error"]["Code"] not in _SETTLING or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 8.0)
    raise AssertionError(f"read of {asset_id} still refused after 10 attempts")


def _refusal(fn):
    """(Error.Code, Error.Message) of a refused call; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the read to be refused, but it returned {result!r}")


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A role allowed GetAssetPropertyValue on one asset reads its DOUBLE latest value under
    value.doubleValue and is refused with AccessDeniedException on a sibling asset, which a twin
    role whose policy names both assets reads.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/userguide/current-values.html
    """
    sw = ctx.client("iotsitewise")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    account = ctx.account
    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    labels = {"sim2real": CHECK}

    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-xsvc-boilermodel-"),
        assetModelProperties=[{"name": "Pressure", "dataType": "DOUBLE", "unit": "kPa",
                               "type": {"measurement": {}}}],
        tags=labels,
    )["assetModelId"]
    assert _UUID.fullmatch(model_id), f"assetModelId is not a lowercase UUID: {model_id!r}"
    children = []
    ctx.on_cleanup(lambda m=model_id: _remove_model(sw, m, children))
    _settle(ctx, "asset model ACTIVE",
            lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]["state"],
            lambda state: state == "ACTIVE")

    boilers = {}
    for which in ("open", "closed"):
        asset_id = sw.create_asset(assetName=ctx.unique_name(f"sim2real-xsvc-boiler-{which}-"),
                                   assetModelId=model_id, tags=labels)["assetId"]
        assert _UUID.fullmatch(asset_id), f"assetId is not a lowercase UUID: {asset_id!r}"
        children.append(asset_id)
        ctx.on_cleanup(lambda a=asset_id: _remove_asset(sw, a))
        boilers[which] = asset_id
    open_id, closed_id = boilers["open"], boilers["closed"]

    # Roles are made before the assets settle, so their policies have time to propagate.
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"},
        "Action": "sts:AssumeRole",
    }]})
    policy = "read-latest-value"
    readers = {}
    for which, scope in (("narrow", [open_id]), ("wide", [open_id, closed_id])):
        name = ctx.unique_name(f"sim2real-xsvc-swread-{which}-")
        arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                              Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
        ctx.on_cleanup(lambda r=name: _remove_role(iam, r, policy))
        assert arn == f"arn:{partition}:iam::{account}:role/{name}", f"role ARN has an unexpected form: {arn!r}"
        iam.put_role_policy(RoleName=name, PolicyName=policy, PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": _READ, "Resource": [
                f"arn:{partition}:iotsitewise:{ctx.region}:{account}:asset/{a}" for a in scope]}],
        }))
        readers[which] = (name, arn)

    prop = {}
    for which, asset_id in boilers.items():
        desc = _settle(ctx, f"{which} asset ACTIVE", lambda a=asset_id: sw.describe_asset(assetId=a),
                       lambda d: d["assetStatus"]["state"] == "ACTIVE")
        prop[which] = desc["assetProperties"][0]["id"]
        assert _UUID.fullmatch(prop[which]), f"{which} property id is not a UUID: {prop[which]!r}"

    ts = int(time.time()) - 45
    readings = {"open": 101.625, "closed": 87.5}
    put = sw.batch_put_asset_property_value(entries=[
        {"entryId": f"seed-{which}", "assetId": boilers[which], "propertyId": prop[which],
         "propertyValues": [{"value": {"doubleValue": readings[which]},
                             "timestamp": {"timeInSeconds": ts, "offsetInNanos": 250000000},
                             "quality": "GOOD"}]}
        for which in ("open", "closed")
    ])
    assert put["errorEntries"] == [], f"seeding the readings failed: {put['errorEntries']!r}"
    _settle(ctx, "both readings stored",
            lambda: [sw.get_asset_property_value(assetId=boilers[w], propertyId=prop[w])
                     .get("propertyValue", {}).get("timestamp", {}).get("timeInSeconds")
                     for w in ("open", "closed")],
            lambda got: got == [ts, ts], limit_s=120.0)

    session = "sim2real-read"
    narrow = _assume(ctx, sts, readers["narrow"][1], session)
    wide = _assume(ctx, sts, readers["wide"][1], session)

    # Positive control: the granted asset's latest DOUBLE reading, nested under value.doubleValue.
    latest = _read_when_allowed(narrow, open_id, prop["open"])["propertyValue"]
    assert latest["value"] == {"doubleValue": readings["open"]}, (
        f"granted read returned value {latest['value']!r}, expected only doubleValue={readings['open']!r}"
    )
    assert latest["timestamp"] == {"timeInSeconds": ts, "offsetInNanos": 250000000}, (
        f"granted read returned timestamp {latest['timestamp']!r}"
    )
    assert latest["quality"] == "GOOD", f"granted read returned quality {latest['quality']!r}"

    got = _refusal(lambda: narrow.get_asset_property_value(assetId=closed_id, propertyId=prop["closed"]))
    caller = f"arn:{partition}:sts::{account}:assumed-role/{readers['narrow'][0]}/{session}"
    target = f"arn:{partition}:iotsitewise:{ctx.region}:{account}:asset/{closed_id}"
    want = ("AccessDeniedException",
            f"User: {caller} is not authorized to perform: {_READ} on resource: {target} "
            f"because no identity-based policy allows the {_READ} action")
    assert got == want, f"read outside the role policy answered {got!r}, expected {want!r}"

    # Twin: a role whose policy also names the refused asset reads its value.
    twin = _read_when_allowed(wide, closed_id, prop["closed"])["propertyValue"]
    assert twin["value"] == {"doubleValue": readings["closed"]}, (
        f"twin read returned value {twin['value']!r}, expected only doubleValue={readings['closed']!r}"
    )
    assert twin["timestamp"]["timeInSeconds"] == ts, f"twin read returned timestamp {twin['timestamp']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
