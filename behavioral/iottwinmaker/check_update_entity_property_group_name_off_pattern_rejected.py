"""update-entity-property-group-name-off-pattern-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-entity-property-group-name-off-pattern-rejected"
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
    bucket = ctx.unique_name("sim2real-tmpg-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _purge_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role = ctx.unique_name("sim2real-tmpg-role-")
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

    workspace = ctx.unique_name("sim2real-tmpg-ws-")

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


def _groups(tm, workspace, entity, component):
    return tm.get_entity(workspaceId=workspace, entityId=entity)["components"][component].get(
        "propertyGroups", {})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateEntity refuses a property group whose propertyNames entry breaks the name pattern with
    ValidationException and adds no group; the same update naming a legal property is stored.

    Reference: https://docs.aws.amazon.com/iot-twinmaker/latest/apireference/API_ComponentPropertyGroupRequest.html
    """
    tm = ctx.client("iottwinmaker")
    workspace = _open_workspace(ctx, tm, ctx.client("s3"), ctx.client("iam"))

    type_id = "com.example.dashboard"
    tm.create_component_type(workspaceId=workspace, componentTypeId=type_id, propertyDefinitions={
        "flow_rate": {"dataType": {"type": "DOUBLE"}},
        "unit": {"dataType": {"type": "STRING"}}})

    def _drop_type():
        tm.delete_component_type(workspaceId=workspace, componentTypeId=type_id)
        _vanish(lambda: tm.get_component_type(workspaceId=workspace, componentTypeId=type_id),
                "component type")

    ctx.on_cleanup(_teardown(_drop_type, "ResourceNotFoundException"))
    _settle(lambda: tm.get_component_type(workspaceId=workspace, componentTypeId=type_id),
            "component type")

    entity = ctx.unique_name("sim2real-valve-")
    tm.create_entity(workspaceId=workspace, entityId=entity, entityName=entity, components={
        "gauge": {"componentTypeId": type_id, "properties": {
            "flow_rate": {"value": {"doubleValue": 12.5}}, "unit": {"value": {"stringValue": "L/min"}}}}})

    def _drop_entity():
        tm.delete_entity(workspaceId=workspace, entityId=entity)
        _vanish(lambda: tm.get_entity(workspaceId=workspace, entityId=entity), "entity")

    ctx.on_cleanup(_teardown(_drop_entity, "ResourceNotFoundException"))
    _settle(lambda: tm.get_entity(workspaceId=workspace, entityId=entity), "entity")
    before = _groups(tm, workspace, entity, "gauge")
    assert "readings" not in before, f"the new component already holds a readings group: {before!r}"

    def _add_group(name):
        return tm.update_entity(workspaceId=workspace, entityId=entity, componentUpdates={"gauge": {
            "updateType": "UPDATE", "propertyGroupUpdates": {"readings": {
                "groupType": "TABULAR", "propertyNames": [name], "updateType": "CREATE"}}}})

    got = _refusal(lambda: _add_group("flow.rate"))
    expected = ("ValidationException",
                "1 validation error detected: Value '[flow.rate]' at 'componentUpdates.gauge.member."
                "propertyGroupUpdates.readings.member.propertyNames' failed to satisfy constraint: "
                "Member must satisfy constraint: [Member must have length less than or equal to 256, "
                "Member must have length greater than or equal to 1, "
                r"Member must satisfy regular expression pattern: [a-zA-Z_\-0-9]+]")
    assert got == expected, f"an off-pattern property name was refused with {got!r}, expected {expected!r}"
    state = tm.get_entity(workspaceId=workspace, entityId=entity)["status"]["state"]
    assert state == "ACTIVE", f"the refused update moved the entity to {state!r}"
    after = _groups(tm, workspace, entity, "gauge")
    assert "readings" not in after, f"the refused update left a readings group: {after!r}"

    _add_group("flow_rate")
    deadline = time.monotonic() + 150.0
    while True:
        entity_now = tm.get_entity(workspaceId=workspace, entityId=entity)
        groups = entity_now["components"]["gauge"].get("propertyGroups", {})
        if entity_now["status"]["state"] == "ACTIVE" and "readings" in groups:
            break
        if entity_now["status"]["state"] == "ERROR" or time.monotonic() > deadline:
            raise AssertionError(f"the legal update never showed a readings group: "
                                 f"state {entity_now['status']['state']!r}, groups {groups!r}")
        time.sleep(2)
    stored = groups["readings"]
    assert stored["groupType"] == "TABULAR", f"the stored group has type {stored['groupType']!r}"
    assert stored["propertyNames"] == ["flow_rate"], (
        f"the stored group lists {stored['propertyNames']!r}, expected ['flow_rate']")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
