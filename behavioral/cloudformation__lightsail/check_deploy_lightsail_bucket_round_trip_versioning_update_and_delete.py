"""deploy-lightsail-bucket-round-trip-versioning-update-and-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lightsail-bucket-round-trip-versioning-update-and-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "lightsail"]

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


def _bounded(ctx, timeout_s):
    """timeout_s, cut to the time the runner has left less 10 s, so the wait fails first."""
    left = ctx.time_left()
    return timeout_s if left is None else max(1.0, min(timeout_s, left - 10.0))


def until_raises(ctx, fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    timeout_s = _bounded(ctx, timeout_s)
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(ctx, fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    timeout_s = _bounded(ctx, timeout_s)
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

_BUNDLE = "small_1_0"


def _bucket_template(bucket_name, versioning):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Store": {
                "Type": "AWS::Lightsail::Bucket",
                "Properties": {
                    "BucketName": bucket_name,
                    "BundleId": _BUNDLE,
                    "ObjectVersioning": versioning,
                    "Tags": [{"Key": "sim2real-store", "Value": bucket_name}],
                },
            },
        },
        "Outputs": {
            "StoreRef": {"Value": {"Ref": "Store"}},
            "StoreArn": {"Value": {"Fn::GetAtt": ["Store", "BucketArn"]}},
            "StoreUrl": {"Value": {"Fn::GetAtt": ["Store", "Url"]}},
        },
    })


def _listed(lightsail, bucket_name):
    """Every GetBuckets entry named ``bucket_name``, read across all pages (pageToken)."""
    found, kw = [], {}
    while True:
        page = lightsail.get_buckets(**kw)
        found += [b for b in page["buckets"] if b["name"] == bucket_name]
        if not page.get("nextPageToken"):
            return found
        kw = {"pageToken": page["nextPageToken"]}


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A stack's AWS::Lightsail::Bucket is a real Lightsail bucket with the template's bundle,
    versioning and tags; an in-place update suspends versioning, and the stack delete removes it.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lightsail-bucket.html
    """
    cfn = ctx.client("cloudformation")
    lightsail = ctx.client("lightsail")
    bucket_name = ctx.unique_name("sim2real-lsbkt-")
    stack = ctx.unique_name("sim2real-lsbktstack-")

    stack_id = create_stack(ctx, cfn, stack, _bucket_template(bucket_name, True))
    status = wait_stack(cfn, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}"
    )
    out = stack_outputs(cfn, stack_id)
    partition = stack_id.split(":")[1]

    listed = until(ctx, lambda: _listed(lightsail, bucket_name), bool)
    assert len(listed) == 1, f"GetBuckets lists {len(listed)} buckets named {bucket_name!r}"
    bucket = listed[0]
    assert out["StoreRef"] == bucket["name"] == bucket_name, (
        f"Ref {out['StoreRef']!r}, listed name {bucket['name']!r}, expected {bucket_name!r}"
    )
    arn_prefix = f"arn:{partition}:lightsail:{ctx.region}:{ctx.account}:Bucket/"
    assert out["StoreArn"] == bucket["arn"] and bucket["arn"].startswith(arn_prefix), (
        f"GetAtt BucketArn {out['StoreArn']!r}, Lightsail arn {bucket['arn']!r}, expected the "
        f"prefix {arn_prefix!r}"
    )
    assert out["StoreUrl"] == bucket["url"], (
        f"GetAtt Url {out['StoreUrl']!r} != Lightsail url {bucket['url']!r}"
    )
    got = {k: bucket.get(k) for k in ("bundleId", "objectVersioning", "resourceType")}
    want = {"bundleId": _BUNDLE, "objectVersioning": "Enabled", "resourceType": "Bucket"}
    assert got == want, f"bucket reads {got!r}, expected {want!r}"
    assert bucket["location"]["regionName"] == ctx.region, (
        f"bucket location {bucket['location']!r}, expected region {ctx.region!r}"
    )
    tag_map = {t["key"]: t.get("value") for t in bucket.get("tags", [])}
    assert tag_map.get("sim2real-store") == bucket_name, f"bucket tags {tag_map!r}"

    # In-place update: versioning turned off reads back as Suspended on the same bucket.
    cfn.update_stack(StackName=stack_id, TemplateBody=_bucket_template(bucket_name, False))
    status = wait_stack(cfn, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"versioning update ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}"
    )
    after = until(ctx,
        lambda: lightsail.get_buckets(bucketName=bucket_name)["buckets"],
        lambda rows: len(rows) == 1 and rows[0].get("objectVersioning") == "Suspended",
    )[0]
    assert (after["arn"], after["createdAt"]) == (bucket["arn"], bucket["createdAt"]), (
        f"the update replaced the bucket: arn {after['arn']!r}, created {after['createdAt']!r}"
    )

    delete_stack(cfn, stack_id)
    until_raises(ctx, lambda: lightsail.get_buckets(bucketName=bucket_name))
    gone = ("NotFoundException", f"Requested resource not found: {{{bucket_name}}}")
    expect_error(lambda: lightsail.get_buckets(bucketName=bucket_name), *gone)
    remaining = _listed(lightsail, bucket_name)
    assert remaining == [], f"bucket {bucket_name!r} is still listed after its stack delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
