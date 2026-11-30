"""get-property-value-reads-value-written-by-update-entity."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-property-value-reads-value-written-by-update-entity"
GROUP = "data-plane"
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
    name = ctx.unique_name("sim2real-twin-rw-").lower()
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
    name = ctx.unique_name("sim2real-twin-rw-")[:64]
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
    ws = ctx.unique_name("sim2real-twin-rw-")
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


def _until_read(read, want, what, budget_s=60.0):
    """Poll ``read()`` until it returns ``want``; a read of an earlier write is allowed meanwhile."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read {got!r}, expected {want!r} within {budget_s}s")
        time.sleep(2)


def _listed(tm, ws, entity_id):
    """Every property ListProperties reports for the Unit component, by name, across pages."""
    out, token = {}, None
    while True:
        kw = {"nextToken": token} if token else {}
        page = tm.list_properties(workspaceId=ws, entityId=entity_id, componentName="Unit", **kw)
        for summary in page["propertySummaries"]:
            out[summary["propertyName"]] = summary.get("value")
        token = page.get("nextToken")
        if not token:
            return out


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A value UpdateEntity sets on a component property is what GetPropertyValue and ListProperties
    then read, a sibling keeps its default, and RESET_VALUE returns the property to its default.

    Reference: https://docs.aws.amazon.com/iot-twinmaker/latest/apireference/API_UpdateEntity.html
    """
    tm = ctx.client("iottwinmaker")
    bucket = _bucket(ctx)
    ws = _workspace(ctx, bucket)

    ct = ctx.unique_name("sim2real.twin.rw.")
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
        entityName=ctx.unique_name("sim2real-twin-rw-unit-"),
        components={"Unit": {"componentTypeId": ct}},
    )["entityId"]

    def drop_entity():
        tm.delete_entity(workspaceId=ws, entityId=entity_id, isRecursive=True)
        _until_gone(lambda: tm.get_entity(workspaceId=ws, entityId=entity_id), "entity")

    ctx.on_cleanup(_teardown(drop_entity, "ResourceNotFoundException"))
    _until_state(lambda: tm.get_entity(workspaceId=ws, entityId=entity_id), "ACTIVE", "entity")

    before = _setpoint(tm, ws, entity_id)
    assert before == (20.0, "auto"), f"a fresh entity read {before!r}, expected the defaults (20.0, 'auto')"

    # a value taken from the clock, so no earlier run's write can satisfy the read
    written = round(30.0 + (time.time() % 1000) / 10.0, 1)
    started = tm.update_entity(
        workspaceId=ws,
        entityId=entity_id,
        componentUpdates={
            "Unit": {
                "updateType": "UPDATE",
                "propertyUpdates": {"Setpoint": {"updateType": "UPDATE", "value": {"doubleValue": written}}},
            }
        },
    )
    assert started["state"] in ("UPDATING", "ACTIVE"), f"UpdateEntity answered state {started['state']!r}"
    _until_state(lambda: tm.get_entity(workspaceId=ws, entityId=entity_id), "ACTIVE", "updated entity")
    _until_read(lambda: _setpoint(tm, ws, entity_id), (written, "auto"), "GetPropertyValue after UpdateEntity")

    listed = _listed(tm, ws, entity_id)
    assert set(listed) == {"Setpoint", "Mode"}, f"ListProperties named {sorted(listed)!r}, expected Mode and Setpoint"
    assert listed["Setpoint"] == {"doubleValue": written}, (
        f"ListProperties reported Setpoint {listed['Setpoint']!r}, expected {{'doubleValue': {written!r}}}"
    )

    tm.update_entity(
        workspaceId=ws,
        entityId=entity_id,
        componentUpdates={
            "Unit": {"updateType": "UPDATE", "propertyUpdates": {"Setpoint": {"updateType": "RESET_VALUE"}}}
        },
    )
    _until_state(lambda: tm.get_entity(workspaceId=ws, entityId=entity_id), "ACTIVE", "reset entity")
    _until_read(lambda: _setpoint(tm, ws, entity_id), (20.0, "auto"), "GetPropertyValue after RESET_VALUE")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
