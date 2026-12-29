"""create-entity-relationship-target-component-name-off-pattern-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-entity-relationship-target-component-name-off-pattern-rejected"
GROUP = "validation"
SERVICES = ["iottwinmaker"]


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
    bucket = ctx.unique_name("sim2real-tmrl-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _purge_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role = ctx.unique_name("sim2real-tmrl-role-")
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

    workspace = ctx.unique_name("sim2real-tmrl-ws-")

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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateEntity refuses a relationship value whose targetComponentName breaks the name pattern
    with ValidationException and creates nothing; the same request naming a legal one is stored.

    Reference: https://docs.aws.amazon.com/iot-twinmaker/latest/apireference/API_RelationshipValue.html
    """
    tm = ctx.client("iottwinmaker")
    workspace = _open_workspace(ctx, tm, ctx.client("s3"), ctx.client("iam"))

    type_id = "com.example.pipework"
    tm.create_component_type(workspaceId=workspace, componentTypeId=type_id, propertyDefinitions={
        "feeds": {"dataType": {"type": "RELATIONSHIP", "relationship": {"relationshipType": "feedsInto"}}},
        "tag": {"dataType": {"type": "STRING"}}})

    def _drop_type():
        tm.delete_component_type(workspaceId=workspace, componentTypeId=type_id)
        _vanish(lambda: tm.get_component_type(workspaceId=workspace, componentTypeId=type_id),
                "component type")

    ctx.on_cleanup(_teardown(_drop_type, "ResourceNotFoundException"))
    _settle(lambda: tm.get_component_type(workspaceId=workspace, componentTypeId=type_id),
            "component type")

    tank = ctx.unique_name("sim2real-tank-")
    tm.create_entity(workspaceId=workspace, entityId=tank, entityName=tank, components={
        "inlet_port": {"componentTypeId": type_id, "properties": {"tag": {"value": {"stringValue": "T-1"}}}}})

    def _drop(entity_id):
        tm.delete_entity(workspaceId=workspace, entityId=entity_id)
        _vanish(lambda: tm.get_entity(workspaceId=workspace, entityId=entity_id), "entity")

    ctx.on_cleanup(_teardown(lambda: _drop(tank), "ResourceNotFoundException"))
    _settle(lambda: tm.get_entity(workspaceId=workspace, entityId=tank), "target entity")

    pump = ctx.unique_name("sim2real-pump-")

    def _create_pump(target_component):
        return tm.create_entity(workspaceId=workspace, entityId=pump, entityName=pump, components={
            "outlet": {"componentTypeId": type_id, "properties": {"feeds": {"value": {
                "relationshipValue": {"targetEntityId": tank, "targetComponentName": target_component}}}}}})

    # Registered before the refused create, so an accepted one is still deleted.
    ctx.on_cleanup(_teardown(lambda: _drop(pump), "ResourceNotFoundException"))
    got = _refusal(lambda: _create_pump("inlet.port"))
    expected = ("ValidationException",
                "1 validation error detected: Value 'inlet.port' at 'components.outlet.member.properties."
                "feeds.member.value.relationshipValue.targetComponentName' failed to satisfy constraint: "
                r"Member must satisfy regular expression pattern: [a-zA-Z_\-0-9]+")
    assert got == expected, f"an off-pattern targetComponentName was refused with {got!r}, expected {expected!r}"
    missing = _refusal(lambda: tm.get_entity(workspaceId=workspace, entityId=pump))
    assert missing == ("ResourceNotFoundException", f"Entity {pump} in workspace {workspace} not found."), (
        f"after the refused create the entity read gave {missing!r}, expected it not to exist")

    _create_pump("inlet_port")
    _settle(lambda: tm.get_entity(workspaceId=workspace, entityId=pump), "entity")
    read = tm.get_property_value(workspaceId=workspace, entityId=pump, componentName="outlet",
                                 selectedProperties=["feeds"])["propertyValues"]
    link = read["feeds"]["propertyValue"]
    assert link == {"relationshipValue": {"targetEntityId": tank, "targetComponentName": "inlet_port"}}, (
        f"the stored relationship reads back as {link!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
