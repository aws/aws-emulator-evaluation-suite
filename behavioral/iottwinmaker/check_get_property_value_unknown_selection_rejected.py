"""get-property-value-unknown-selection-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-property-value-unknown-selection-rejected"
GROUP = "validation"
SERVICES = ["iottwinmaker"]


def _code_and_message(fn):
    """(code, message, HTTP status) of the ClientError ``fn()`` raises; an accepted call fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"].get("HTTPStatusCode")
    raise AssertionError(f"expected a ValidationException, the call answered {result.get('propertyValues')!r}")


def _cleanup(undo, *gone_codes):
    """Run ``undo``; only the resource's own not-found codes are swallowed."""

    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return go


def _wait_absent(read, what):
    """Bounded poll until ``read()`` raises ResourceNotFoundException."""
    for _ in range(25):
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"{what} still exists 50 s after its delete returned")


def _wait_active(read, what):
    """Bounded poll until the resource's status.state is ACTIVE; ERROR fails immediately."""
    last = {}
    for _ in range(25):
        last = read().get("status", {})
        if last.get("state") == "ACTIVE":
            return
        if last.get("state") == "ERROR":
            raise AssertionError(f"{what} went to ERROR: {last!r}")
        time.sleep(2)
    raise AssertionError(f"{what} did not become ACTIVE, last status {last!r}")


def _workspace(ctx, tm, s3, iam):
    """A workspace of the check's own, with its own bucket and service role."""
    bucket = ctx.unique_name("sim2real-twin-sel-").lower()
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def drop_bucket():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_cleanup(drop_bucket, "NoSuchBucket"))

    role = ctx.unique_name("sim2real-twin-selrole-")
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                                     "Principal": {"Service": "iottwinmaker.amazonaws.com"}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_cleanup(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:GetBucketLocation", "s3:ListBucket", "s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}]}
    iam.put_role_policy(RoleName=role, PolicyName="workspace-bucket", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_cleanup(lambda: iam.delete_role_policy(RoleName=role, PolicyName="workspace-bucket"),
                            "NoSuchEntity"))

    ws = ctx.unique_name("sim2real-twin-selws-")
    for attempt in range(10):
        try:
            tm.create_workspace(workspaceId=ws, s3Location=f"arn:aws:s3:::{bucket}", role=role_arn,
                                tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A role created moments ago may not be assumable yet.
            if exc.response["Error"]["Code"] not in ("ValidationException", "AccessDeniedException") or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
    ctx.on_cleanup(_cleanup(lambda: tm.delete_workspace(workspaceId=ws), "ResourceNotFoundException"))
    return ws


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetPropertyValue refuses with 400 ValidationException a selected property the component does not
    define and a component the entity does not have, while the defined property on the defined
    component resolves to its value.
    """
    tm = ctx.client("iottwinmaker")
    ws = _workspace(ctx, tm, ctx.client("s3"), ctx.client("iam"))

    ct = "sim2real.twin.thermostat"
    tm.create_component_type(
        workspaceId=ws, componentTypeId=ct,
        propertyDefinitions={"Setpoint": {"dataType": {"type": "INTEGER"}, "defaultValue": {"integerValue": 21}}},
    )
    ctx.on_cleanup(_cleanup(
        lambda: (tm.delete_component_type(workspaceId=ws, componentTypeId=ct),
                 _wait_absent(lambda: tm.get_component_type(workspaceId=ws, componentTypeId=ct), "component type")),
        "ResourceNotFoundException",
    ))
    _wait_active(lambda: tm.get_component_type(workspaceId=ws, componentTypeId=ct), "component type")

    entity = ctx.unique_name("sim2real-twin-room-")
    tm.create_entity(workspaceId=ws, entityId=entity, entityName=entity,
                     components={"Climate": {"componentTypeId": ct, "properties": {
                         "Setpoint": {"value": {"integerValue": 19}}}}})
    ctx.on_cleanup(_cleanup(
        lambda: (tm.delete_entity(workspaceId=ws, entityId=entity),
                 _wait_absent(lambda: tm.get_entity(workspaceId=ws, entityId=entity), "entity")),
        "ResourceNotFoundException",
    ))
    _wait_active(lambda: tm.get_entity(workspaceId=ws, entityId=entity), "entity")

    values = tm.get_property_value(workspaceId=ws, entityId=entity, componentName="Climate",
                                   selectedProperties=["Setpoint"])["propertyValues"]
    assert values["Setpoint"]["propertyValue"] == {"integerValue": 19}, (
        f"expected the entity's override 19 for Setpoint, got {values['Setpoint']!r}"
    )

    got = _code_and_message(lambda: tm.get_property_value(
        workspaceId=ws, entityId=entity, componentName="Climate", selectedProperties=["Humidity"]))
    want = ("ValidationException", "Following properties not present in component Climate: [Humidity].", 400)
    assert got == want, f"selecting an undefined property: expected {want!r}, got {got!r}"

    code, message, status = _code_and_message(lambda: tm.get_property_value(
        workspaceId=ws, entityId=entity, componentName="Lighting", selectedProperties=["Setpoint"]))
    assert (code, status) == ("ValidationException", 400), (
        f"naming a component the entity lacks: expected ValidationException with HTTP 400, got {code!r} with {status!r}"
    )
    message = message or ""
    assert message.startswith("Component Lighting of Entity ") and message.endswith(" not found."), (
        f"the refusal message does not report component Lighting as not found: {message!r}"
    )
    assert entity in message and ws in message, (
        f"the refusal message does not name the entity and the workspace: {message!r}"
    )

    components = tm.get_entity(workspaceId=ws, entityId=entity)["components"]
    assert set(components) == {"Climate"}, f"the refused reads changed the entity's components: {sorted(components)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
