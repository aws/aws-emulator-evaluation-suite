"""deploy-threat-entity-set-reads-back-through-guardduty-and-stack-delete-removes-it."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-threat-entity-set-reads-back-through-guardduty-and-stack-delete-removes-it"
GROUP = "deploy"
SERVICES = ["cloudformation", "guardduty"]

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

_NO_SET = ("ResourceNotFoundException", "The specified entity set does not exist.")
_ENTRIES = "192.0.2.17\n198.51.100.0/28\nmalicious.example.com\n"


def _region_detector(gd):
    """The Region's one GuardDuty detector; the check only creates sets beneath it."""
    ids = paginate(gd, "list_detectors", "DetectorIds")
    assert len(ids) == 1, f"expected one GuardDuty detector in the Region, found {len(ids)}"
    return ids[0]


def _drop_bucket(s3, bucket):
    """Delete every object version in the list bucket, then the bucket; a failure raises."""
    try:
        versions = paginate(s3, "list_object_versions", "Versions", Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for v in versions:
        s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _list_bucket(ctx, s3, bucket, key):
    """A private bucket holding the entity list the set points at."""
    kw = {}
    if ctx.region != "us-east-1":  # CreateBucket refuses an explicit us-east-1 constraint
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **kw)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})
    s3.put_object(Bucket=bucket, Key=key, Body=_ENTRIES.encode())


def _template(detector_id, name, location, label):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Entities": {"Type": "AWS::GuardDuty::ThreatEntitySet", "Properties": {
            "DetectorId": detector_id,
            "Name": name,
            "Format": "TXT",
            "Location": location,
            "ExpectedBucketOwner": {"Ref": "AWS::AccountId"},
            "Activate": False,
            "Tags": [{"Key": "sim2real-entities", "Value": label}],
        }}},
        "Outputs": {
            "SetRef": {"Value": {"Ref": "Entities"}},
            "SetId": {"Value": {"Fn::GetAtt": ["Entities", "Id"]}},
            "SetStatus": {"Value": {"Fn::GetAtt": ["Entities", "Status"]}},
        },
    })


def _stack_tags(stack, stack_id, label):
    """The template tag, the stack tag and the three aws:cloudformation tags the stack adds."""
    return {"sim2real-entities": label, "sim2real": stack,
            "aws:cloudformation:stack-name": stack, "aws:cloudformation:stack-id": stack_id,
            "aws:cloudformation:logical-id": "Entities"}


def _own_set_ids(gd, detector_id):
    return paginate(gd, "list_threat_entity_sets", "ThreatEntitySetIds", DetectorId=detector_id)


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control",
      "requires:guardduty-detector")
def run(ctx) -> None:
    """A stacked GuardDuty threat entity set reads back through GuardDuty with its template values.

    An in-place rename keeps its id, and deleting the stack removes the set from the detector.
    """
    cf = ctx.client("cloudformation")
    gd = ctx.client("guardduty")
    s3 = ctx.client("s3")
    detector_id = _region_detector(gd)
    stack = ctx.unique_name("sim2real-cfngd-tes-")
    bucket = ctx.unique_name("sim2real-cfngd-tes-list-").lower()
    key = "entities/threats.txt"
    location = f"s3://{bucket}/{key}"
    first, second = f"{stack}-a", f"{stack}-b"
    _list_bucket(ctx, s3, bucket, key)

    stack_id = create_stack(ctx, cf, stack, _template(detector_id, first, location, "first"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    set_id = out["SetId"]
    assert re.fullmatch(r"[0-9a-f]{32}", set_id), (
        f"GetAtt Id is not a 32-hex GuardDuty id ({len(set_id)} chars)"
    )
    # The resource's primary identifier is the pair (Id, DetectorId), and Ref joins it with "|".
    assert out["SetRef"] == f"{set_id}|{detector_id}", (
        f"Ref {out['SetRef']!r} is not the set id and the detector id joined by '|'"
    )

    listed = until(lambda: _own_set_ids(gd, detector_id), lambda ids: set_id in ids)
    assert listed.count(set_id) == 1, f"ListThreatEntitySets holds the Ref {listed.count(set_id)}x"
    got = gd.get_threat_entity_set(DetectorId=detector_id, ThreatEntitySetId=set_id)
    view = {k: got.get(k) for k in ("Name", "Format", "Location", "ExpectedBucketOwner", "Status")}
    want = {"Name": first, "Format": "TXT", "Location": location,
            "ExpectedBucketOwner": ctx.account, "Status": "INACTIVE"}
    assert view == want, f"GetThreatEntitySet reads {view!r}, expected {want!r}"
    assert out["SetStatus"] == got["Status"], (
        f"GetAtt Status {out['SetStatus']!r} differs from GuardDuty's {got['Status']!r}"
    )
    want_tags = _stack_tags(stack, stack_id, "first")
    assert got.get("Tags") == want_tags, f"set tags {got.get('Tags')!r}, expected {want_tags!r}"

    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(detector_id, second, location, "second"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"rename update ended {status!r}"
    assert stack_outputs(cf, stack_id)["SetId"] == set_id, "the rename replaced the set"
    renamed = until(
        lambda: gd.get_threat_entity_set(DetectorId=detector_id, ThreatEntitySetId=set_id),
        lambda r: r.get("Name") == second,
    )
    after = {k: renamed.get(k) for k in ("Name", "Location", "Status", "Tags")}
    want_after = {"Name": second, "Location": location, "Status": "INACTIVE",
                  "Tags": _stack_tags(stack, stack_id, "second")}
    assert after == want_after, f"after the update the set reads {after!r}, expected {want_after!r}"

    delete_stack(cf, stack_id)
    gone = until(lambda: _own_set_ids(gd, detector_id), lambda ids: set_id not in ids)
    assert set_id not in gone, f"ListThreatEntitySets still holds the deleted set {set_id!r}"
    read = lambda: gd.get_threat_entity_set(DetectorId=detector_id, ThreatEntitySetId=set_id)  # noqa: E731
    until_raises(read)
    expect_error(read, *_NO_SET)
    expect_error(
        lambda: gd.update_threat_entity_set(
            DetectorId=detector_id, ThreatEntitySetId=set_id, Name=first
        ),
        *_NO_SET,
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
