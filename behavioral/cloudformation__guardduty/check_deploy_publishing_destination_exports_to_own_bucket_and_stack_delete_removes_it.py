"""deploy-publishing-destination-exports-to-own-bucket-and-stack-delete-removes-it."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-publishing-destination-exports-to-own-bucket-and-stack-delete-removes-it"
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

_INVALID = "The request is rejected because the one or more input parameters have invalid values."
_DEAD_READ = ("BadRequestException", _INVALID)
_NO_DESTINATION = ("The request failed because no publishingDestination exists with the provided"
                   " publishingDestinationId.")
_DEAD_UPDATE = ("BadRequestException", _NO_DESTINATION)


def _detector(gd):
    """The Region's one GuardDuty detector; the destination is created under it, nothing more."""
    ids = paginate(gd, "list_detectors", "DetectorIds")
    assert len(ids) == 1, f"expected one GuardDuty detector in the Region, found {len(ids)}"
    return ids[0]


def _grant(source_account, source_arn, **statement):
    """A statement for the GuardDuty service principal acting for this detector only."""
    return {"Effect": "Allow", "Principal": {"Service": "guardduty.amazonaws.com"},
            "Condition": {"StringEquals": {"aws:SourceAccount": source_account,
                                           "aws:SourceArn": source_arn}}, **statement}


def _empty_then_delete(s3, bucket):
    """Delete every object version GuardDuty or the check wrote, then the bucket."""
    try:
        versions = paginate(s3, "list_object_versions", "Versions", Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for v in versions:
        s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _export_bucket(ctx, s3, bucket, partition, detector_arn):
    kw = {}
    if ctx.region != "us-east-1":  # CreateBucket refuses an explicit us-east-1 constraint
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **kw)
    ctx.on_cleanup(lambda: _empty_then_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})
    arn = f"arn:{partition}:s3:::{bucket}"
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [
        _grant(ctx.account, detector_arn, Action="s3:GetBucketLocation", Resource=arn),
        _grant(ctx.account, detector_arn, Action="s3:PutObject", Resource=f"{arn}/*"),
    ]}))
    return arn


def _export_key(ctx, kms, partition, detector_arn, label):
    """A symmetric key GuardDuty may generate data keys under; it is retired after the stack."""
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
         "Action": "kms:*", "Resource": "*"},
        _grant(ctx.account, detector_arn, Action="kms:GenerateDataKey", Resource="*"),
    ]}
    meta = kms.create_key(Description=f"{label} findings export", Policy=json.dumps(policy),
                          Tags=[{"TagKey": "sim2real", "TagValue": label}])["KeyMetadata"]
    ctx.on_cleanup(lambda k=meta["KeyId"]: kms.schedule_key_deletion(KeyId=k,
                                                                     PendingWindowInDays=7))
    return meta["Arn"]


def _template(detector_id, bucket_arn, key_arn, label):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Export": {"Type": "AWS::GuardDuty::PublishingDestination", "Properties": {
            "DetectorId": detector_id,
            "DestinationType": "S3",
            "DestinationProperties": {"DestinationArn": bucket_arn, "KmsKeyArn": key_arn},
            "Tags": [{"Key": "sim2real-export", "Value": label}],
        }}},
        "Outputs": {
            "ExportRef": {"Value": {"Ref": "Export"}},
            "ExportId": {"Value": {"Fn::GetAtt": ["Export", "Id"]}},
        },
    })


def _tags(stack, stack_id, label):
    """The template tag, the stack's own tag and the aws:cloudformation tags it propagates."""
    return {"sim2real-export": label, "sim2real": stack, "aws:cloudformation:stack-name": stack,
            "aws:cloudformation:stack-id": stack_id, "aws:cloudformation:logical-id": "Export"}


def _destination_ids(gd, detector_id):
    """Every destination id on the detector, following NextToken (the SDK has no paginator)."""
    ids, kw = [], {}
    while True:
        page = gd.list_publishing_destinations(DetectorId=detector_id, **kw)
        ids += [d["DestinationId"] for d in page["Destinations"]]
        if not page.get("NextToken"):
            return ids
        kw = {"NextToken": page["NextToken"]}


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control",
      "requires:guardduty-detector")
def run(ctx) -> None:
    """A stacked GuardDuty publishing destination reaches PUBLISHING to the check's own bucket and key.

    GuardDuty reads back the templated bucket, key and tags; deleting the stack removes it.
    """
    cf = ctx.client("cloudformation")
    gd = ctx.client("guardduty")
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    detector_id = _detector(gd)
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    detector_arn = f"arn:{partition}:guardduty:{ctx.region}:{ctx.account}:detector/{detector_id}"
    stack = ctx.unique_name("sim2real-cfngd-pub-")
    bucket = ctx.unique_name("sim2real-cfngd-pub-out-").lower()
    # Bucket and key are registered before the stack, so they are retired after it is gone.
    bucket_arn = _export_bucket(ctx, s3, bucket, partition, detector_arn)
    key_arn = _export_key(ctx, kms, partition, detector_arn, stack)

    stack_id = create_stack(ctx, cf, stack, _template(detector_id, bucket_arn, key_arn, "first"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    dest_id = out["ExportId"]
    assert re.fullmatch(r"[0-9a-f]{32}", dest_id), (
        f"GetAtt Id is not a 32-hex GuardDuty id ({len(dest_id)} chars)"
    )
    assert out["ExportRef"] == dest_id, f"Ref {out['ExportRef']!r} differs from GetAtt Id {dest_id!r}"
    listed = until(lambda: _destination_ids(gd, detector_id), lambda ids: dest_id in ids)
    assert listed.count(dest_id) == 1, f"ListPublishingDestinations holds it {listed.count(dest_id)}x"

    read = lambda: gd.describe_publishing_destination(DetectorId=detector_id, DestinationId=dest_id)  # noqa: E731
    # GuardDuty verifies the bucket and key before it publishes; PUBLISHING is the settled state.
    got = until(read, lambda r: r["Status"] in {"PUBLISHING"}, timeout_s=300)
    view = {k: got.get(k) for k in ("DestinationId", "DestinationType", "Status",
                                    "DestinationProperties", "Tags")}
    want = {"DestinationId": dest_id, "DestinationType": "S3", "Status": "PUBLISHING",
            "DestinationProperties": {"DestinationArn": bucket_arn, "KmsKeyArn": key_arn},
            "Tags": _tags(stack, stack_id, "first")}
    assert view == want, f"DescribePublishingDestination reads {view!r}, expected {want!r}"
    # The verified destination is usable: GuardDuty itself wrote under AWSLogs/ in the bucket.
    keys = until(lambda: [o["Key"] for o in paginate(s3, "list_objects_v2", "Contents",
                                                       Bucket=bucket)], lambda ks: "AWSLogs/" in ks)
    assert "AWSLogs/" in keys, f"the export bucket holds {keys!r}, with no GuardDuty AWSLogs/"

    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(detector_id, bucket_arn, key_arn, "second"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"tag update ended {status!r}"
    assert stack_outputs(cf, stack_id)["ExportId"] == dest_id, "the tag update replaced it"
    retagged = until(read, lambda r: r.get("Tags", {}).get("sim2real-export") == "second")
    assert retagged["Tags"] == _tags(stack, stack_id, "second"), (
        f"after the update the destination is tagged {retagged['Tags']!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(read)
    expect_error(read, *_DEAD_READ)
    expect_error(
        lambda: gd.update_publishing_destination(
            DetectorId=detector_id, DestinationId=dest_id,
            DestinationProperties={"DestinationArn": bucket_arn, "KmsKeyArn": key_arn},
        ),
        *_DEAD_UPDATE,
    )
    left = until(lambda: _destination_ids(gd, detector_id), lambda ids: dest_id not in ids)
    assert dest_id not in left, "ListPublishingDestinations still holds the deleted destination"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
