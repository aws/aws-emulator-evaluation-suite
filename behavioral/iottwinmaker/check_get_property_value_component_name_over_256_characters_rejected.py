"""get-property-value-component-name-over-256-characters-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-property-value-component-name-over-256-characters-rejected"
GROUP = "validation"
SERVICES = ["iottwinmaker"]

_NAME_LIMIT = 256


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as done."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but answered {result!r}")


def _settle(read, what, budget_s=150.0):
    """Poll ``read()`` until its status reaches ACTIVE; ERROR or the deadline raises."""
    deadline = time.monotonic() + budget_s
    while True:
        state = read()["status"]["state"]
        if state == "ACTIVE":
            return
        if state == "ERROR" or time.monotonic() > deadline:
            raise AssertionError(f"{what} ended in state {state!r} instead of ACTIVE")
        time.sleep(2)


def _vanish(read, what, budget_s=150.0):
    """Poll ``read()`` until it answers ResourceNotFoundException."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} was still readable {budget_s}s after its delete")
        time.sleep(2)


def _purge_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _remove_role(iam, role):
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _open_workspace(ctx, tm, s3, iam):
    """A workspace backed by its own bucket and a role the service assumes to reach it."""
    bucket = ctx.unique_name("sim2real-tmcn-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _purge_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role = ctx.unique_name("sim2real-tmcn-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "iottwinmaker.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="workspace-bucket", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucket*"],
             "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
             "Resource": f"arn:aws:s3:::{bucket}/*"}]}))

    workspace = ctx.unique_name("sim2real-tmcn-ws-")

    def _close():
        tm.delete_workspace(workspaceId=workspace)
        _vanish(lambda: tm.get_workspace(workspaceId=workspace), "workspace")

    # A role this new is refused as unassumable until IAM has propagated it.
    delay = 2.0
    for attempt in range(8):
        try:
            tm.create_workspace(workspaceId=workspace, role=role_arn,
                                s3Location=f"arn:aws:s3:::{bucket}", tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ValidationException", "AccessDeniedException") \
                    or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    ctx.on_cleanup(_teardown(_close, "ResourceNotFoundException"))
    return workspace


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetPropertyValue reads a property through a component name of exactly 256 characters and
    refuses a 257-character componentName with ValidationException naming the length bound.

    Reference: https://docs.aws.amazon.com/iot-twinmaker/latest/apireference/API_GetPropertyValue.html
    """
    tm = ctx.client("iottwinmaker")
    workspace = _open_workspace(ctx, tm, ctx.client("s3"), ctx.client("iam"))

    type_id = "com.example.nameplate"
    tm.create_component_type(workspaceId=workspace, componentTypeId=type_id, propertyDefinitions={
        "serial": {"dataType": {"type": "STRING"}}})

    def _drop_type():
        tm.delete_component_type(workspaceId=workspace, componentTypeId=type_id)
        _vanish(lambda: tm.get_component_type(workspaceId=workspace, componentTypeId=type_id),
                "component type")

    ctx.on_cleanup(_teardown(_drop_type, "ResourceNotFoundException"))
    _settle(lambda: tm.get_component_type(workspaceId=workspace, componentTypeId=type_id),
            "component type")

    longest = ("nameplate_" + "n" * _NAME_LIMIT)[:_NAME_LIMIT]
    entity = ctx.unique_name("sim2real-boiler-")
    tm.create_entity(workspaceId=workspace, entityId=entity, entityName=entity, components={
        longest: {"componentTypeId": type_id,
                  "properties": {"serial": {"value": {"stringValue": "SN-4471"}}}}})

    def _drop_entity():
        tm.delete_entity(workspaceId=workspace, entityId=entity)
        _vanish(lambda: tm.get_entity(workspaceId=workspace, entityId=entity), "entity")

    ctx.on_cleanup(_teardown(_drop_entity, "ResourceNotFoundException"))
    _settle(lambda: tm.get_entity(workspaceId=workspace, entityId=entity), "entity")

    read = tm.get_property_value(workspaceId=workspace, entityId=entity, componentName=longest,
                                 selectedProperties=["serial"])["propertyValues"]
    assert sorted(read) == ["serial"], f"a 256-character componentName read properties {sorted(read)!r}"
    value = read["serial"]["propertyValue"]
    assert value == {"stringValue": "SN-4471"}, f"the serial property read back as {value!r}"
    named = read["serial"]["propertyReference"]["componentName"]
    assert named == longest, f"the read names a component of {len(named)} characters, expected 256"

    too_long = longest + "n"
    got = _refusal(lambda: tm.get_property_value(
        workspaceId=workspace, entityId=entity, componentName=too_long, selectedProperties=["serial"]))
    expected = ("ValidationException",
                f"1 validation error detected: Value '{too_long}' at 'componentName' failed to satisfy "
                f"constraint: Member must have length less than or equal to {_NAME_LIMIT}")
    assert got == expected, f"a 257-character componentName was refused with {got!r}, expected {expected!r}"

    again = tm.get_property_value(workspaceId=workspace, entityId=entity, componentName=longest,
                                  selectedProperties=["serial"])["propertyValues"]
    assert again["serial"]["propertyValue"] == {"stringValue": "SN-4471"}, (
        f"after the refusal the 256-character read gave {again!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
