"""deploy-guardduty-threatintelset-unsupported-format-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-guardduty-threatintelset-unsupported-format-rejected"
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
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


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


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


# ---- Check-specific: the template, then run(). ----

# GuardDuty's enum deserializer refuses the unknown format before reading any other member.
_BAD_FORMAT = (
    "The request is rejected because the JSON could not be processed. "
    "(Service: GuardDuty, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "InvalidRequest",
)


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


def _detector(gd):
    """The Region's single GuardDuty detector; zero or several fail."""
    ids = paginate(gd, "list_detectors", "DetectorIds")
    assert len(ids) == 1, (
        f"needs exactly one GuardDuty detector (requires:guardduty-detector), found {len(ids)}"
    )
    return ids[0]


def _remove_bucket(s3, bucket):
    for entry in paginate(s3, "list_objects_v2", "Contents", Bucket=bucket):
        s3.delete_object(Bucket=bucket, Key=entry["Key"])
    s3.delete_bucket(Bucket=bucket)


def _intel_stack(name, list_format, location):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Detector": {"Type": "String"}},
        "Resources": {"Feed": {"Type": "AWS::GuardDuty::ThreatIntelSet", "Properties": {
            "DetectorId": {"Ref": "Detector"},
            "Name": name,
            "Format": list_format,
            "Location": location,
            "Activate": False,
        }}},
        "Outputs": {"FeedId": {"Value": {"Ref": "Feed"}}},
    })


def _other_set_names(gd, detector, own_id):
    """Names of the detector's listed sets other than ``own_id``.

    A set another run deletes between the listing and the read is passed over, never failed on.
    """
    names = set()
    for set_id in paginate(gd, "list_threat_intel_sets", "ThreatIntelSetIds",
                           DetectorId=detector):
        if set_id == own_id:
            continue
        try:
            names.add(gd.get_threat_intel_set(DetectorId=detector,
                                              ThreatIntelSetId=set_id)["Name"])
        except ClientError as exc:
            if exc.response["ResponseMetadata"]["HTTPStatusCode"] >= 500:
                raise
    return names


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control",
      "requires:guardduty-detector")
def run(ctx) -> None:
    """A GuardDuty ThreatIntelSet declaring an unsupported Format fails and rolls back.

    GuardDuty refuses the format and no set of that name exists, while the same template with
    the TXT format deploys an inactive set.
    """
    cf = ctx.client("cloudformation")
    gd = ctx.client("guardduty")
    s3 = ctx.client("s3")
    detector = _detector(gd)
    bucket = ctx.unique_name("sim2real-cfngdfmt-")
    good_name = ctx.unique_name("sim2real-feed-txt-")
    bad_name = ctx.unique_name("sim2real-feed-csv-")
    params = [{"ParameterKey": "Detector", "ParameterValue": detector}]

    where = {}
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})
    s3.put_object(Bucket=bucket, Key="feed.txt", Body=b"203.0.113.50\n")
    location = f"s3://{bucket}/feed.txt"

    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfngdfmt-ok-"),
                           _intel_stack(good_name, "TXT", location), Parameters=params)
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", (
        f"TXT control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    control_id = stack_outputs(cf, good_id)["FeedId"]

    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfngdfmt-bad-"),
                          _intel_stack(bad_name, "CSV", location), Parameters=params)
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"the CSV stack ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by GuardDuty: {rows!r}"
    got = handler_reason(failed_reason(stack_events(cf, bad_id), "Feed"),
                         ctx.account, bad_name, detector, bucket)
    assert got == _BAD_FORMAT, f"handler reason {got!r}, expected {_BAD_FORMAT!r}"

    # The control, read by its own id, is listed and TXT; no other listed set has the bad name.
    listed = until(lambda: paginate(gd, "list_threat_intel_sets", "ThreatIntelSetIds",
                                    DetectorId=detector), lambda ids: control_id in ids)
    assert control_id in listed, "the TXT control set is not listed"
    control = gd.get_threat_intel_set(DetectorId=detector, ThreatIntelSetId=control_id)
    seen = (control["Name"], control["Format"], control["Status"], control["Location"])
    assert seen == (good_name, "TXT", "INACTIVE", location), f"the control set reads {seen!r}"
    assert bad_name not in _other_set_names(gd, detector, control_id), (
        "a set with the refused format's name exists"
    )

    # The control set is deleted before its bucket: wait for its terminal DELETED status here.
    delete_stack(cf, good_id)
    done = until(lambda: gd.get_threat_intel_set(DetectorId=detector,
                                                 ThreatIntelSetId=control_id),
                 lambda r: r.get("Status") == "DELETED")
    assert done["Status"] == "DELETED", f"the control set ends {done['Status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
