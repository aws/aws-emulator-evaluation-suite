"""deploy-stack-name-over-128-characters-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-stack-name-over-128-characters-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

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


def _expect_error(fn, expected, undo=None):
    """Assert ``fn()`` raises exactly the ``expected`` ``(code, message)`` pair.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == expected, f"expected {expected!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {expected!r} but the call succeeded: {result!r}")


# ---- Check-specific ----

_LIMIT = 128
_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_BUCKET_GONE = ("404", "Not Found")


def _bucket_template(bucket):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Store": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": bucket}}},
        "Outputs": {"StoreRef": {"Value": {"Ref": "Store"}}},
    })


def _padded(prefix, length):
    """``prefix`` extended with letters to exactly ``length`` characters."""
    assert len(prefix) < length, f"prefix {prefix!r} is already {len(prefix)} characters"
    return prefix + "-" + "n" * (length - len(prefix) - 1)


def _stack_tags(s3, bucket):
    tag_set = s3.get_bucket_tagging(Bucket=bucket)["TagSet"]
    return {t["Key"]: t["Value"] for t in tag_set}


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStack refuses a 129-character stack name with ValidationError and creates no bucket.

    A name of exactly 128 characters deploys, and S3 tags its bucket with that full stack name.
    """
    cf = ctx.client("cloudformation")
    s3 = ctx.client("s3")

    # Positive control: the longest legal name deploys the same template shape.
    good_name = _padded(ctx.unique_name("sim2real-xsvc-cfnlen-ok"), _LIMIT)
    good_bucket = ctx.unique_name("sim2real-xsvc-cfnlen-ok-").lower()
    assert len(good_name) == _LIMIT, f"control name is {len(good_name)} characters"
    good_id = create_stack(ctx, cf, good_name, _bucket_template(good_bucket))
    arn_shape = (rf"arn:aws[-a-z]*:cloudformation:{re.escape(ctx.region)}:{ctx.account}"
                 rf":stack/{re.escape(good_name)}/{_UUID}")
    assert re.fullmatch(arn_shape, good_id), (
        f"CreateStack returned a StackId not shaped as this stack's ARN ({len(good_id)} chars)"
    )
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", (
        f"128-character stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    described = cf.describe_stacks(StackName=good_name)["Stacks"][0]
    assert (described["StackName"], described["StackId"]) == (good_name, good_id), (
        f"DescribeStacks by the 128-character name read {described['StackName']!r}"
    )
    # The stack name reaches S3 whole, as the bucket's CloudFormation system tag.
    want = {"aws:cloudformation:stack-name": good_name, "aws:cloudformation:stack-id": good_id,
            "aws:cloudformation:logical-id": "Store", "sim2real": good_name}
    seen = until(lambda: _stack_tags(s3, good_bucket), lambda t: set(want) <= set(t))
    got = {k: seen[k] for k in want}
    assert got == want, f"bucket tags {got!r}, expected {want!r}"

    # The break: one character more, same template shape with its own bucket name.
    bad_name = _padded(ctx.unique_name("sim2real-xsvc-cfnlen-no"), _LIMIT + 1)
    bad_bucket = ctx.unique_name("sim2real-xsvc-cfnlen-no-").lower()
    assert len(bad_name) == _LIMIT + 1, f"refused name is {len(bad_name)} characters"
    _expect_error(
        lambda: cf.create_stack(StackName=bad_name, TemplateBody=_bucket_template(bad_bucket),
                                Tags=[{"Key": "sim2real", "Value": bad_name[:_LIMIT]}]),
        ("ValidationError", f"Stack name cannot exceed {_LIMIT} characters"),
        undo=lambda r: ctx.on_cleanup(lambda sid=r["StackId"]: delete_stack(cf, sid)),
    )
    # Nothing was provisioned for the refused name: its bucket does not exist in S3.
    _expect_error(lambda: s3.head_bucket(Bucket=bad_bucket), _BUCKET_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
