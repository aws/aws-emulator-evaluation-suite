"""deploy-guardduty-trustedentityset-read-back-relocate-then-stack-delete."""
from __future__ import annotations

import json
import time
from datetime import timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-guardduty-trustedentityset-read-back-relocate-then-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "guardduty", "s3"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack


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

_NO_SET = ("ResourceNotFoundException", "The specified entity set does not exist.")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone (references/cleanup-and-leaks.md).
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _detector_id(gd):
    """The Region's single GuardDuty detector; zero or several fail."""
    found = paginate(gd, "list_detectors", "DetectorIds")
    assert len(found) == 1, (
        f"this check needs the Region's single GuardDuty detector (requires:guardduty-detector); "
        f"ListDetectors returned {len(found)}"
    )
    return found[0]


def _drop_bucket(s3, bucket):
    for item in paginate(s3, "list_objects_v2", "Contents", Bucket=bucket):
        s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _stack_body(set_name, location):
    trusted = {"Type": "AWS::GuardDuty::TrustedEntitySet", "Properties": {
        "DetectorId": {"Ref": "DetectorId"},
        "Name": set_name,
        "Format": "TXT",
        "Location": location,
        "Activate": False,
        "ExpectedBucketOwner": {"Ref": "AWS::AccountId"},
        "Tags": [{"Key": "sim2real-trusted", "Value": "allowlist"}],
    }}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"DetectorId": {"Type": "String"}},
        "Resources": {"Trusted": trusted},
        "Outputs": {
            "SetRef": {"Value": {"Ref": "Trusted"}},
            "SetStatus": {"Value": {"Fn::GetAtt": ["Trusted", "Status"]}},
            "SetCreatedAt": {"Value": {"Fn::GetAtt": ["Trusted", "CreatedAt"]}},
        },
    })


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control",
      "requires:guardduty-detector")
def run(ctx) -> None:
    """A CloudFormation GuardDuty TrustedEntitySet matches GuardDuty's read and moves in place.

    Templated properties, tags and the Status GetAtt agree with GetTrustedEntitySet; an update
    moves the same set to a new object; after the stack delete it can be neither read nor updated.
    """
    cf = ctx.client("cloudformation")
    gd = ctx.client("guardduty")
    s3 = ctx.client("s3")
    detector = _detector_id(gd)
    bucket = ctx.unique_name("sim2real-cfngdtrust-")
    stack = ctx.unique_name("sim2real-cfngdtrust-stack-")
    set_name = ctx.unique_name("sim2real-trusted-")

    create = {}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **create)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": stack}]})
    s3.put_object(Bucket=bucket, Key="trusted/v1.txt", Body=b"192.0.2.44\nexample.com\n")
    s3.put_object(Bucket=bucket, Key="trusted/v2.txt", Body=b"198.51.100.0/28\n")
    v1, v2 = f"s3://{bucket}/trusted/v1.txt", f"s3://{bucket}/trusted/v2.txt"

    params = [{"ParameterKey": "DetectorId", "ParameterValue": detector}]
    stack_id = create_stack(ctx, cf, stack, _stack_body(set_name, v1), Parameters=params)
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    outputs = stack_outputs(cf, stack_id)
    ref = outputs["SetRef"]

    # The resource's Ref joins the set's id to the detector id with "|"; the detector's listing
    # holds that id once.
    parts = ref.split("|")
    assert len(parts) == 2 and parts[0] and parts[1] == detector, (
        f"Ref has {len(parts)} '|'-separated part(s), expected the set id and the detector id"
    )
    set_id = parts[0]
    ids = until(lambda: paginate(gd, "list_trusted_entity_sets", "TrustedEntitySetIds",
                                 DetectorId=detector), lambda found: set_id in found)
    assert ids.count(set_id) == 1, f"the stack's set is listed {ids.count(set_id)} times"

    read = gd.get_trusted_entity_set(DetectorId=detector, TrustedEntitySetId=set_id)
    tags_want = {
        "sim2real": stack, "sim2real-trusted": "allowlist",
        "aws:cloudformation:stack-name": stack, "aws:cloudformation:logical-id": "Trusted",
        "aws:cloudformation:stack-id": stack_id,
    }
    fields = {k: read.get(k) for k in ("Name", "Format", "Location", "Status",
                                       "ExpectedBucketOwner", "Tags")}
    want = {"Name": set_name, "Format": "TXT", "Location": v1, "Status": "INACTIVE",
            "ExpectedBucketOwner": ctx.account, "Tags": tags_want}
    assert fields == want, f"GetTrustedEntitySet read {fields!r}, expected {want!r}"
    assert outputs["SetStatus"] == read["Status"], (
        f"GetAtt Status {outputs['SetStatus']!r} but GuardDuty reads {read['Status']!r}"
    )
    created = read["CreatedAt"].astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert outputs["SetCreatedAt"] == created, (
        f"GetAtt CreatedAt {outputs['SetCreatedAt']!r} but GuardDuty reads {created!r}"
    )

    partition = stack_id.split(":")[1]
    arn = (f"arn:{partition}:guardduty:{ctx.region}:{ctx.account}:detector/{detector}"
           f"/trustedentityset/{set_id}")
    arn_tags = gd.list_tags_for_resource(ResourceArn=arn)["Tags"]
    assert arn_tags == tags_want, f"tags read by the set's ARN {arn_tags!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_stack_body(set_name, v2), Parameters=params)
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"relocating update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    assert stack_outputs(cf, stack_id)["SetRef"] == ref, "the relocation replaced the set"
    moved = gd.get_trusted_entity_set(DetectorId=detector, TrustedEntitySetId=set_id)
    moved = {k: moved.get(k) for k in ("Name", "Location", "Status")}
    assert moved == {"Name": set_name, "Location": v2, "Status": "INACTIVE"}, (
        f"after the update the set reads {moved!r}"
    )

    # Once the stack is gone, GuardDuty refuses both a read and an update of the set by id.
    delete_stack(cf, stack_id)

    def read_set():
        return gd.get_trusted_entity_set(DetectorId=detector, TrustedEntitySetId=set_id)

    until_raises(read_set)
    expect_error(read_set, *_NO_SET)
    expect_error(lambda: gd.update_trusted_entity_set(
        DetectorId=detector, TrustedEntitySetId=set_id, Location=v1), *_NO_SET)
    left = until(lambda: paginate(gd, "list_trusted_entity_sets", "TrustedEntitySetIds",
                                  DetectorId=detector), lambda found: set_id not in found)
    assert set_id not in left, "the deleted set is still listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
