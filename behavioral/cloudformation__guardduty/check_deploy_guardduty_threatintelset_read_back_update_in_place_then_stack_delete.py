"""deploy-guardduty-threatintelset-read-back-update-in-place-then-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-guardduty-threatintelset-read-back-update-in-place-then-stack-delete"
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


# ---- Check-specific: the template, then run(). ----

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


def _only_detector(gd):
    """The Region's single GuardDuty detector; zero or several fail."""
    ids = paginate(gd, "list_detectors", "DetectorIds")
    assert len(ids) == 1, (
        f"expected exactly one GuardDuty detector in the Region (requires:guardduty-detector), "
        f"found {len(ids)}"
    )
    return ids[0]


def _empty_and_delete_bucket(s3, bucket):
    for obj in paginate(s3, "list_objects_v2", "Contents", Bucket=bucket):
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _list_bucket(ctx, s3, bucket):
    """A private bucket holding the check's plaintext lists; emptied and deleted last."""
    kw = {}
    if ctx.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **kw)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})


def _template(set_name, location):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Detector": {"Type": "String"}},
        "Resources": {"Intel": {"Type": "AWS::GuardDuty::ThreatIntelSet", "Properties": {
            "DetectorId": {"Ref": "Detector"},
            "Name": set_name,
            "Format": "TXT",
            "Location": location,
            "Activate": False,
            "ExpectedBucketOwner": {"Ref": "AWS::AccountId"},
            "Tags": [{"Key": "sim2real-intel", "Value": set_name}],
        }}},
        "Outputs": {
            "IntelRef": {"Value": {"Ref": "Intel"}},
            "IntelId": {"Value": {"Fn::GetAtt": ["Intel", "Id"]}},
        },
    })


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control",
      "requires:guardduty-detector")
def run(ctx) -> None:
    """A CloudFormation GuardDuty ThreatIntelSet reads back through GuardDuty, updates in place.

    Name, format, location, owner, status and tags match the template; an update renames and
    relocates the same set; the stack delete leaves it DELETED, untagged and unlisted.
    """
    cf = ctx.client("cloudformation")
    gd = ctx.client("guardduty")
    s3 = ctx.client("s3")
    detector = _only_detector(gd)
    bucket = ctx.unique_name("sim2real-cfngdintel-")
    stack = ctx.unique_name("sim2real-cfngdintel-stack-")
    first_name = ctx.unique_name("sim2real-intel-a-")
    second_name = ctx.unique_name("sim2real-intel-b-")

    _list_bucket(ctx, s3, bucket)
    s3.put_object(Bucket=bucket, Key="first.txt", Body=b"192.0.2.10\n198.51.100.0/24\n")
    s3.put_object(Bucket=bucket, Key="second.txt", Body=b"203.0.113.7\n")
    first_loc = f"s3://{bucket}/first.txt"
    second_loc = f"s3://{bucket}/second.txt"

    params = [{"ParameterKey": "Detector", "ParameterValue": detector}]
    stack_id = create_stack(ctx, cf, stack, _template(first_name, first_loc), Parameters=params)
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    set_id = out["IntelRef"]
    assert out["IntelId"] == set_id, f"GetAtt Id {out['IntelId']!r} != Ref {set_id!r}"

    # Ref against GuardDuty's own listing of the detector's threat intel sets.
    listed = until(lambda: paginate(gd, "list_threat_intel_sets", "ThreatIntelSetIds",
                                    DetectorId=detector), lambda ids: set_id in ids)
    assert listed.count(set_id) == 1, f"the set is listed {listed.count(set_id)} times"

    got = gd.get_threat_intel_set(DetectorId=detector, ThreatIntelSetId=set_id)
    got.pop("ResponseMetadata", None)
    system = {"aws:cloudformation:stack-name": stack, "aws:cloudformation:logical-id": "Intel",
              "aws:cloudformation:stack-id": stack_id, "sim2real": stack}
    want_tags = {**system, "sim2real-intel": first_name}
    want = {"Name": first_name, "Format": "TXT", "Location": first_loc, "Status": "INACTIVE",
            "ExpectedBucketOwner": ctx.account, "Tags": want_tags}
    assert got == want, f"GetThreatIntelSet read {got!r}, expected {want!r}"

    # The set's ARN, built from the stack's partition, addresses the same tags.
    partition = stack_id.split(":")[1]
    arn = (f"arn:{partition}:guardduty:{ctx.region}:{ctx.account}:detector/{detector}"
           f"/threatintelset/{set_id}")
    by_arn = gd.list_tags_for_resource(ResourceArn=arn)["Tags"]
    assert by_arn == want_tags, f"tags by ARN {by_arn!r}, expected {want_tags!r}"

    # Name and Location update without interruption: the same id carries the new values.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(second_name, second_loc),
                    Parameters=params)
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"rename update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    assert stack_outputs(cf, stack_id)["IntelRef"] == set_id, "the update replaced the set"
    after = gd.get_threat_intel_set(DetectorId=detector, ThreatIntelSetId=set_id)
    after = {k: after.get(k) for k in ("Name", "Location", "Format", "Tags")}
    want_after = {"Name": second_name, "Location": second_loc, "Format": "TXT",
                  "Tags": {**system, "sim2real-intel": second_name}}
    assert after == want_after, f"after the update the set reads {after!r}"

    # A deleted set still answers GetThreatIntelSet by id: its terminal status is DELETED, its
    # tags are gone, and the detector's listing drops it.
    delete_stack(cf, stack_id)
    gone = until(lambda: gd.get_threat_intel_set(DetectorId=detector, ThreatIntelSetId=set_id),
                 lambda r: r.get("Status") == "DELETED")
    gone = {k: gone.get(k) for k in ("Name", "Location", "Status", "Tags")}
    want_gone = {"Name": second_name, "Location": second_loc, "Status": "DELETED", "Tags": {}}
    assert gone == want_gone, f"after the stack delete the set reads {gone!r}"
    remaining = until(lambda: paginate(gd, "list_threat_intel_sets", "ThreatIntelSetIds",
                                       DetectorId=detector), lambda ids: set_id not in ids)
    assert set_id not in remaining, "the deleted set is still listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
