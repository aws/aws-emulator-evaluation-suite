"""deploy-connect-instance-storage-config-s3-round-trip-update-then-child-and-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-connect-instance-storage-config-s3-round-trip-update-then-child-and-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "connect"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_NO_BUCKET = ("NoSuchBucket", "The specified bucket does not exist")


def _template(alias, bucket, prefix, with_storage=True):
    resources = {
        "Instance": {
            "Type": "AWS::Connect::Instance",
            "Properties": {
                "IdentityManagementType": "CONNECT_MANAGED",
                "InstanceAlias": alias,
                "Attributes": {"InboundCalls": False, "OutboundCalls": False},
            },
        },
        "Transcripts": {
            "Type": "AWS::S3::Bucket",
            "Properties": {
                "BucketName": bucket,
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True, "BlockPublicPolicy": True,
                    "IgnorePublicAcls": True, "RestrictPublicBuckets": True,
                },
            },
        },
    }
    outputs = {"InstanceArn": {"Value": {"Fn::GetAtt": ["Instance", "Arn"]}}}
    if with_storage:
        resources["ChatStorage"] = {
            "Type": "AWS::Connect::InstanceStorageConfig",
            "Properties": {
                "InstanceArn": {"Fn::GetAtt": ["Instance", "Arn"]},
                "ResourceType": "CHAT_TRANSCRIPTS",
                "StorageType": "S3",
                "S3Config": {"BucketName": {"Ref": "Transcripts"}, "BucketPrefix": prefix},
            },
        }
        outputs["StorageRef"] = {"Value": {"Ref": "ChatStorage"}}
        outputs["StorageAssociation"] = {
            "Value": {"Fn::GetAtt": ["ChatStorage", "AssociationId"]}}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": outputs,
    })


def _chat_configs(connect, instance_id):
    return paginate(connect, "list_instance_storage_configs", "StorageConfigs",
                    InstanceId=instance_id, ResourceType="CHAT_TRANSCRIPTS")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation Connect chat-transcript storage config reads back as the stack's S3 bucket.

    Its bucket and prefix match and the prefix updates in place; dropping it disassociates it
    while the instance answers, and deleting the stack removes the instance and the bucket.
    """
    cf = ctx.client("cloudformation")
    connect = ctx.client("connect")
    s3 = ctx.client("s3")
    stack = ctx.unique_name("sim2real-cfnisc-")
    alias = ctx.unique_name("sim2real-isc-")
    bucket = ctx.unique_name("sim2real-cfnisc-chat-")

    stack_id = create_stack(ctx, cf, stack, _template(alias, bucket, "chats/first"))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]

    instances = [i for i in paginate(connect, "list_instances", "InstanceSummaryList")
                 if i.get("InstanceAlias") == alias]
    assert [i["Arn"] for i in instances] == [out["InstanceArn"]], (
        f"ListInstances with the alias: {len(instances)} entries; outputs {sorted(out)!r}"
    )
    instance_id = instances[0]["Id"]
    instance_arn = f"arn:{partition}:connect:{ctx.region}:{ctx.account}:instance/{instance_id}"
    assert out["InstanceArn"] == instance_arn, "instance GetAtt Arn is not the documented form"
    association = out["StorageAssociation"]
    want_ref = f"{instance_arn}|{association}|CHAT_TRANSCRIPTS"
    assert out["StorageRef"] == want_ref, "Ref is not instance ARN|association id|resource type"

    # The association is the instance's only chat-transcript storage, in Connect's own list.
    listed = until(lambda: _chat_configs(connect, instance_id), bool)
    want = {"AssociationId": association, "StorageType": "S3",
            "S3Config": {"BucketName": bucket, "BucketPrefix": "chats/first"}}
    assert listed == [want], f"ListInstanceStorageConfigs read {listed!r}, expected [{want!r}]"
    got = connect.describe_instance_storage_config(
        InstanceId=instance_id, AssociationId=association, ResourceType="CHAT_TRANSCRIPTS",
    )["StorageConfig"]
    assert got == want, f"DescribeInstanceStorageConfig read {got!r}, expected {want!r}"
    s3.head_bucket(Bucket=bucket)

    # The prefix changes in place: the same association now points at a new prefix.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(alias, bucket, "chats/second"))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"prefix update ended {status!r}"
    assert stack_outputs(cf, stack_id)["StorageAssociation"] == association, (
        "the prefix update replaced the association"
    )
    moved = connect.describe_instance_storage_config(
        InstanceId=instance_id, AssociationId=association, ResourceType="CHAT_TRANSCRIPTS",
    )["StorageConfig"]
    want_moved = dict(want, S3Config={"BucketName": bucket, "BucketPrefix": "chats/second"})
    assert moved == want_moved, f"after the update the association reads {moved!r}"

    # Child before parent: dropping the config disassociates it while the instance answers.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(alias, bucket, "chats/second", False))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"storage-removing update ended {status!r}"
    live = connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"]
    assert live == "ACTIVE", f"instance reads {live!r} after the child update"
    remaining = until(lambda: _chat_configs(connect, instance_id), lambda c: not c)
    assert remaining == [], f"chat storage still listed: {remaining!r}"
    expect_error(
        lambda: connect.describe_instance_storage_config(
            InstanceId=instance_id, AssociationId=association, ResourceType="CHAT_TRANSCRIPTS"),
        "ResourceNotFoundException", "Resource not found",
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: connect.describe_instance(InstanceId=instance_id))
    expect_error(lambda: connect.describe_instance(InstanceId=instance_id),
                 "ResourceNotFoundException", f"Instance {instance_id} not found")
    expect_error(lambda: s3.list_objects_v2(Bucket=bucket), *_NO_BUCKET)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
