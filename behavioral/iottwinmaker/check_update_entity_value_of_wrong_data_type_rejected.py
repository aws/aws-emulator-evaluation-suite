"""update-entity-value-of-wrong-data-type-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-entity-value-of-wrong-data-type-rejected"
GROUP = "overly-permissive"
SERVICES = ["iottwinmaker"]

def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until_gone(read, what, budget_s=300.0):
    """Poll ``read()`` until it raises ResourceNotFoundException."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still present after {budget_s}s")
        time.sleep(2)


def _until_state(read, want, what, budget_s=120.0):
    """Poll ``read()`` until its status.state is ``want``; ERROR ends the wait as a failure."""
    deadline = time.monotonic() + budget_s
    while True:
        resp = read()
        state = resp["status"]["state"]
        if state == want:
            return resp
        if state == "ERROR" or time.monotonic() > deadline:
            raise AssertionError(f"{what} reached {state!r}, not {want!r}: {resp['status']!r}")
        time.sleep(2)


def _bucket(ctx):
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-twin-ty-").lower()
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def drop():
        listing = s3.list_objects_v2(Bucket=name).get("Contents", [])
        for obj in listing:
            s3.delete_object(Bucket=name, Key=obj["Key"])
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(drop, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _role(ctx, principal, inline=None):
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-twin-ty-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def drop():
        for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=pol)
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(drop, "NoSuchEntity"))
    if inline:
        iam.put_role_policy(RoleName=name, PolicyName="twin-access", PolicyDocument=json.dumps(inline))
    return arn


def _workspace(ctx, bucket):
    tm = ctx.client("iottwinmaker")
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetBucket*", "s3:GetObject", "s3:ListBucket", "s3:PutObject", "s3:DeleteObject"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            },
        ],
    }
    role_arn = _role(ctx, "iottwinmaker.amazonaws.com", policy)
    ws = ctx.unique_name("sim2real-twin-ty-")
    for attempt in range(10):
        try:
            tm.create_workspace(
                workspaceId=ws,
                s3Location=f"arn:aws:s3:::{bucket}",
                role=role_arn,
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # the workspace role is checked as soon as it is named; IAM may still be propagating it
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))

    def drop():
        tm.delete_workspace(workspaceId=ws)
        _until_gone(lambda: tm.get_workspace(workspaceId=ws), f"workspace {ws}")

    ctx.on_cleanup(_teardown(drop, "ResourceNotFoundException"))
    return ws


def _setpoint(tm, ws, entity_id):
    resp = tm.get_property_value(
        workspaceId=ws, entityId=entity_id, componentName="Unit", selectedProperties=["Setpoint", "Mode"]
    )
    vals = resp["propertyValues"]
    return vals["Setpoint"]["propertyValue"]["doubleValue"], vals["Mode"]["propertyValue"]["stringValue"]


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _set(tm, ws, entity_id, value):
    return tm.update_entity(
        workspaceId=ws,
        entityId=entity_id,
        componentUpdates={
            "Unit": {
                "updateType": "UPDATE",
                "propertyUpdates": {"Setpoint": {"updateType": "UPDATE", "value": value}},
            }
        },
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateEntity refuses a string value for a DOUBLE property and leaves the stored value as it was,
    while the same update carrying a double is applied and read back by GetPropertyValue.

    Reference: https://docs.aws.amazon.com/iot-twinmaker/latest/apireference/API_UpdateEntity.html
    """
    tm = ctx.client("iottwinmaker")
    bucket = _bucket(ctx)
    ws = _workspace(ctx, bucket)

    ct = ctx.unique_name("sim2real.twin.ty.")
    tm.create_component_type(
        workspaceId=ws,
        componentTypeId=ct,
        propertyDefinitions={
            "Setpoint": {"dataType": {"type": "DOUBLE"}, "defaultValue": {"doubleValue": 20.0}},
            "Mode": {"dataType": {"type": "STRING"}, "defaultValue": {"stringValue": "auto"}},
        },
    )

    def drop_ct():
        tm.delete_component_type(workspaceId=ws, componentTypeId=ct)
        _until_gone(lambda: tm.get_component_type(workspaceId=ws, componentTypeId=ct), f"component type {ct}")

    ctx.on_cleanup(_teardown(drop_ct, "ResourceNotFoundException"))
    _until_state(lambda: tm.get_component_type(workspaceId=ws, componentTypeId=ct), "ACTIVE", "component type")

    entity_id = tm.create_entity(
        workspaceId=ws,
        entityName=ctx.unique_name("sim2real-twin-ty-unit-"),
        components={"Unit": {"componentTypeId": ct}},
    )["entityId"]

    def drop_entity():
        tm.delete_entity(workspaceId=ws, entityId=entity_id, isRecursive=True)
        _until_gone(lambda: tm.get_entity(workspaceId=ws, entityId=entity_id), "entity")

    ctx.on_cleanup(_teardown(drop_entity, "ResourceNotFoundException"))
    _until_state(lambda: tm.get_entity(workspaceId=ws, entityId=entity_id), "ACTIVE", "entity")

    got = _refusal(lambda: _set(tm, ws, entity_id, {"stringValue": "41.5"}))
    assert got == (
        "ValidationException",
        "Missing DOUBLE data value for DOUBLE data type property Setpoint in Component: Unit",
    ), f"a string value for a DOUBLE property gave {got!r}"

    entity = tm.get_entity(workspaceId=ws, entityId=entity_id)
    assert entity["status"]["state"] == "ACTIVE", f"the refused update left the entity {entity['status']!r}"
    after_refusal = _setpoint(tm, ws, entity_id)
    assert after_refusal == (20.0, "auto"), f"after the refused update the entity read {after_refusal!r}, not its defaults"

    _set(tm, ws, entity_id, {"doubleValue": 41.5})
    _until_state(lambda: tm.get_entity(workspaceId=ws, entityId=entity_id), "ACTIVE", "updated entity")
    deadline = time.monotonic() + 60
    while True:
        applied = _setpoint(tm, ws, entity_id)
        if applied == (41.5, "auto"):
            break
        assert time.monotonic() < deadline, f"the double update read back {applied!r}, expected (41.5, 'auto')"
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
