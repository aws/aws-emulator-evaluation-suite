"""batch-put-entry-outside-role-policy-denied-beside-ingested-entry."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-put-entry-outside-role-policy-denied-beside-ingested-entry"
GROUP = "entry-authorization"
SERVICES = ["iam", "iotsitewise"]

_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_ACTION = "iotsitewise:BatchPutAssetPropertyValue"


def _gone(undo, *missing: str):
    """Cleanup that runs ``undo()``; only the resource's own not-found codes count as done."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _wait_for(ctx, what: str, read, ok, cap_s: float = 240.0):
    """Re-read until ``ok(value)``; raises naming the last value when the bound runs out."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    stop = time.monotonic() + max(5.0, min(cap_s, left - 60.0))
    pause = 1.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _drop_asset(sw, asset_id: str) -> None:
    """Start the asset's delete; the model's teardown waits for it to finish."""
    _gone(lambda: sw.delete_asset(assetId=asset_id), "ResourceNotFoundException")()


def _drop_model(sw, model_id: str, asset_ids) -> None:
    """Wait (40 s at most) until every asset of the model is gone, then delete the model."""
    stop = time.monotonic() + 40.0
    for asset_id in asset_ids:
        while True:
            try:
                sw.describe_asset(assetId=asset_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    break
                raise
            if time.monotonic() > stop:
                raise AssertionError(f"asset {asset_id} still present 40 s into teardown")
            time.sleep(2.0)
    _gone(lambda: sw.delete_asset_model(assetModelId=model_id), "ResourceNotFoundException")()


def _drop_role(iam, role: str, policy: str) -> None:
    """Remove the inline policy, then the role; a missing one is already undone."""
    _gone(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")()
    _gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _allow_put(partition: str, region: str, account: str, asset_ids) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": _ACTION,
            "Resource": [f"arn:{partition}:iotsitewise:{region}:{account}:asset/{a}" for a in asset_ids],
        }],
    })


def _session_client(ctx, sts, role_arn: str, session: str):
    """An iotsitewise client signing as a fresh session of ``role_arn``; retries trust propagation."""
    pause = 2.0
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 8.0)
    return ctx.client("iotsitewise", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _entry(entry_id: str, asset_id: str, prop_id: str, value: float, ts: int) -> dict:
    return {
        "entryId": entry_id, "assetId": asset_id, "propertyId": prop_id,
        "propertyValues": [{
            "value": {"doubleValue": value},
            "timestamp": {"timeInSeconds": ts, "offsetInNanos": 0},
            "quality": "GOOD",
        }],
    }


def _put_until_authorized(session_sw, entries, want_ok, cap_s: float = 120.0):
    """Send ``entries`` until every id in ``want_ok`` is absent from errorEntries (IAM propagation)."""
    stop = time.monotonic() + cap_s
    pause = 2.0
    resp = None
    for _ in range(10):
        try:
            resp = session_sw.batch_put_asset_property_value(entries=entries)
        except ClientError as exc:
            # A new session's token can be refused for a moment before the service accepts it.
            if exc.response["Error"]["Code"] != "UnrecognizedClientException":
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 8.0)
            continue
        failed = {e["entryId"] for e in resp["errorEntries"]}
        if not failed & set(want_ok):
            return resp
        codes = {err["errorCode"] for e in resp["errorEntries"] for err in e["errors"]}
        assert codes == {"AccessDeniedException"}, (
            f"an entry the policy will allow failed for a reason other than propagation: "
            f"{resp['errorEntries']!r}"
        )
        if time.monotonic() > stop:
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)
    raise AssertionError(f"entries {sorted(want_ok)!r} still refused; last answer {resp!r}")


def _history(sw, asset_id: str, prop_id: str, start: int, end: int):
    resp = sw.get_asset_property_value_history(
        assetId=asset_id, propertyId=prop_id, startDate=start, endDate=end,
        timeOrdering="ASCENDING", maxResults=20,
    )
    return [
        (p["timestamp"]["timeInSeconds"], p["value"].get("doubleValue"))
        for p in resp["assetPropertyValueHistory"]
    ]


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A role allowed BatchPutAssetPropertyValue on one asset gets an AccessDeniedException entry for
    another asset in the same request while its own entry is stored and the refused point never
    lands; a twin role whose policy also names the second asset stores an entry there.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/userguide/security_iam_service-with-iam-id-based-policies.html
    """
    sw = ctx.client("iotsitewise")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    tag = {"sim2real": CHECK}
    account = ctx.account
    partition = sts.get_caller_identity()["Arn"].split(":")[1]

    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-xsvc-pumpmodel-"),
        assetModelProperties=[{"name": "FlowRate", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        tags=tag,
    )["assetModelId"]
    assert _ID.fullmatch(model_id), f"assetModelId is not a lowercase UUID: {model_id!r}"
    made = []
    ctx.on_cleanup(lambda m=model_id: _drop_model(sw, m, made))
    _wait_for(ctx, "asset model ACTIVE",
              lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]["state"],
              lambda s: s == "ACTIVE")

    assets = {}
    for label in ("granted", "withheld"):
        asset_id = sw.create_asset(
            assetName=ctx.unique_name(f"sim2real-xsvc-pump-{label}-"), assetModelId=model_id, tags=tag,
        )["assetId"]
        assert _ID.fullmatch(asset_id), f"assetId is not a lowercase UUID: {asset_id!r}"
        made.append(asset_id)
        ctx.on_cleanup(lambda a=asset_id: _drop_asset(sw, a))
        assets[label] = asset_id
    granted, withheld = assets["granted"], assets["withheld"]

    # Both roles exist before either is used, so their policies propagate while the assets settle.
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"},
        "Action": "sts:AssumeRole",
    }]})
    policy = "put-asset-values"
    roles = {}
    for label, scope in (("one", [granted]), ("both", [granted, withheld])):
        name = ctx.unique_name(f"sim2real-xsvc-swput-{label}-")
        arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                              Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
        ctx.on_cleanup(lambda r=name: _drop_role(iam, r, policy))
        assert arn == f"arn:{partition}:iam::{account}:role/{name}", f"role ARN has an unexpected form: {arn!r}"
        iam.put_role_policy(RoleName=name, PolicyName=policy,
                            PolicyDocument=_allow_put(partition, ctx.region, account, scope))
        roles[label] = (name, arn)

    props = {}
    for label, asset_id in assets.items():
        desc = _wait_for(ctx, f"{label} asset ACTIVE", lambda a=asset_id: sw.describe_asset(assetId=a),
                         lambda d: d["assetStatus"]["state"] == "ACTIVE")
        props[label] = desc["assetProperties"][0]["id"]
        assert _ID.fullmatch(props[label]), f"{label} property id is not a UUID: {props[label]!r}"

    session = "sim2real-put"
    one_sw = _session_client(ctx, sts, roles["one"][1], session)
    both_sw = _session_client(ctx, sts, roles["both"][1], session)
    now = int(time.time())
    t_control, t_mixed = now - 120, now - 60

    # Positive control: an entry for the granted asset alone is stored.
    control = _put_until_authorized(
        one_sw, [_entry("control", granted, props["granted"], 3.5, t_control)], {"control"})
    assert control["errorEntries"] == [], f"control entry was refused: {control['errorEntries']!r}"

    refused = _entry("refused", withheld, props["withheld"], 9.75, t_mixed)
    mixed = one_sw.batch_put_asset_property_value(entries=[
        _entry("allowed", granted, props["granted"], 4.25, t_mixed), refused,
    ])
    errors = mixed["errorEntries"]
    assert [e["entryId"] for e in errors] == ["refused"], (
        f"expected only the entry for the withheld asset to fail, got {errors!r}"
    )
    assert len(errors[0]["errors"]) == 1, f"refused entry carries {errors[0]['errors']!r}"
    err = errors[0]["errors"][0]
    caller = f"arn:{partition}:sts::{account}:assumed-role/{roles['one'][0]}/{session}"
    resource = f"arn:{partition}:iotsitewise:{ctx.region}:{account}:asset/{withheld}"
    got = (err["errorCode"], err["errorMessage"])
    want = ("AccessDeniedException",
            f"User: {caller} is not authorized to perform: {_ACTION} on resource: {resource} "
            f"because no identity-based policy allows the {_ACTION} action")
    assert got == want, f"refused entry error was {got!r}, expected {want!r}"
    stamps = [(s["timeInSeconds"], s["offsetInNanos"]) for s in err["timestamps"]]
    assert stamps == [(t_mixed, 0)], f"refused entry names timestamps {stamps!r}, expected the one sent"

    # The authorized entry of the same request is stored; the refused one is not.
    window = (now - 300, now + 60)
    stored = _wait_for(ctx, "granted asset holds the control and mixed points",
                       lambda: _history(sw, granted, props["granted"], *window),
                       lambda h: len(h) >= 2, cap_s=120.0)
    assert stored == [(t_control, 3.5), (t_mixed, 4.25)], (
        f"granted asset history is {stored!r}, expected the control and the allowed entry"
    )
    # The withheld history stays empty across reads spaced over a settled interval.
    for _ in range(4):
        absent = _history(sw, withheld, props["withheld"], *window)
        assert absent == [], f"the refused entry reached the withheld asset: {absent!r}"
        time.sleep(5.0)

    # Twin: a role whose policy names the withheld asset stores an entry with its own timestamp
    # and value, so a late store of the refused point would show beside it.
    t_twin = now - 30
    twin = _put_until_authorized(
        both_sw, [_entry("twin", withheld, props["withheld"], 11.5, t_twin)], {"twin"})
    assert twin["errorEntries"] == [], f"twin role's entry was refused: {twin['errorEntries']!r}"
    landed = _wait_for(ctx, "withheld asset holds the twin role's point",
                       lambda: _history(sw, withheld, props["withheld"], *window),
                       lambda h: len(h) >= 1, cap_s=120.0)
    assert landed == [(t_twin, 11.5)], (
        f"withheld asset history is {landed!r}, expected only the twin role's point"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
