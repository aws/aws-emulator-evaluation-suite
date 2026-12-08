"""deploy-distribution-origin-from-a-bucket-attribute-the-bucket-does-not-declare-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-distribution-origin-from-a-bucket-attribute-the-bucket-does-not-declare-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "cloudfront", "s3"]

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


def is_subsequence(want, rows):
    """True when ``want`` occurs in ``rows`` in order (gaps allowed)."""
    it = iter(rows)
    return all(w in it for w in want)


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


def _template(bucket, comment, attribute):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Bucket": {"Type": "AWS::S3::Bucket", "Properties": {
                "BucketName": bucket,
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True, "BlockPublicPolicy": True,
                    "IgnorePublicAcls": True, "RestrictPublicBuckets": True,
                },
            }},
            "Distribution": {"Type": "AWS::CloudFront::Distribution", "Properties": {
                "DistributionConfig": {
                    "Enabled": False,
                    "Comment": comment,
                    "PriceClass": "PriceClass_100",
                    "Origins": [{
                        "Id": "bucket-origin",
                        "DomainName": {"Fn::GetAtt": ["Bucket", attribute]},
                        "S3OriginConfig": {"OriginAccessIdentity": ""},
                    }],
                    "DefaultCacheBehavior": {
                        "TargetOriginId": "bucket-origin",
                        "ViewerProtocolPolicy": "https-only",
                        "ForwardedValues": {"QueryString": False},
                    },
                },
            }},
        },
        "Outputs": {
            "Id": {"Value": {"Ref": "Distribution"}},
            "OriginDomain": {"Value": {"Fn::GetAtt": ["Bucket", "RegionalDomainName"]}},
        },
    })


def _budget(ctx, cap_s):
    """The smaller of ``cap_s`` and the time the runner leaves this check, less a margin."""
    left = ctx.time_left()
    return cap_s if left is None else max(30.0, min(cap_s, left - 60.0))


def _distributions_commented(cloudfront, comment):
    """Ids of the account's distributions whose Comment is ``comment``, across every page."""
    ids, marker = [], None
    while True:
        page = cloudfront.list_distributions(**({"Marker": marker} if marker else {}))
        listing = page["DistributionList"]
        ids.extend(d["Id"] for d in listing.get("Items", []) if d.get("Comment") == comment)
        if not listing.get("IsTruncated"):
            return ids
        marker = listing["NextMarker"]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An origin read with Fn::GetAtt RegionalDomain, which AWS::S3::Bucket lacks, rolls back.

    No distribution is created and the bucket is removed; RegionalDomainName deploys instead.
    """
    cf = ctx.client("cloudformation")
    cloudfront = ctx.client("cloudfront")
    s3 = ctx.client("s3")
    good_stack = ctx.unique_name("sim2real-cfnbatt-good-")
    bad_stack = ctx.unique_name("sim2real-cfnbatt-bad-")
    good_bucket = ctx.unique_name("sim2real-cfnbatt-gb-").lower()
    bad_bucket = ctx.unique_name("sim2real-cfnbatt-bb-").lower()

    bad_id = create_stack(ctx, cf, bad_stack, _template(bad_bucket, bad_stack, "RegionalDomain"))
    status = wait_stack(cf, bad_id, timeout_s=_budget(ctx, 600.0))
    rows = decisive_rows(stack_events(cf, bad_id), "Bucket", "Distribution")
    assert status == "ROLLBACK_COMPLETE", (
        f"stack reading Bucket.RegionalDomain ended {status!r}: {rows!r}"
    )
    assert is_subsequence([("Bucket", "CREATE_COMPLETE"), ("Bucket", "DELETE_COMPLETE")], rows), (
        f"Bucket rows {rows!r}, expected it created then removed"
    )
    dist_rows = [r for r in rows if r[0] == "Distribution"]
    assert dist_rows == [("Distribution", "CREATE_FAILED"), ("Distribution", "DELETE_COMPLETE")], (
        f"Distribution rows {dist_rows!r}, expected it to fail before it was ever created"
    )
    refused = _distributions_commented(cloudfront, bad_stack)
    assert refused == [], f"{len(refused)} distribution(s) carry the rolled-back stack's comment"
    until_raises(lambda: s3.head_bucket(Bucket=bad_bucket))
    expect_error(lambda: s3.head_bucket(Bucket=bad_bucket), "404", "Not Found")

    # The twin differs only in the attribute name, and deploys a distribution on the bucket.
    good_id = create_stack(ctx, cf, good_stack,
                           _template(good_bucket, good_stack, "RegionalDomainName"))
    status = wait_stack(cf, good_id, timeout_s=_budget(ctx, 1200.0))
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    out = stack_outputs(cf, good_id)
    dist_id = out["Id"]
    # The listing is eventually consistent: poll it to a bounded deadline.
    list_deadline = time.monotonic() + _budget(ctx, 120.0)
    while dist_id not in (listed := _distributions_commented(cloudfront, good_stack)):
        if time.monotonic() > list_deadline:
            raise AssertionError(
                f"ListDistributions does not list the control distribution {dist_id!r}"
            )
        time.sleep(2)
    assert listed == [dist_id], (
        f"ListDistributions lists {listed!r} for the control stack, expected {dist_id!r} once"
    )
    config = cloudfront.get_distribution_config(Id=dist_id)["DistributionConfig"]
    origins = [o["DomainName"] for o in config["Origins"]["Items"]]
    assert origins == [out["OriginDomain"]], (
        f"control origins {origins!r}, the bucket's RegionalDomainName is {out['OriginDomain']!r}"
    )
    delete_stack(cf, good_id)
    no_distribution = ("NoSuchDistribution", "The specified distribution does not exist.")
    expect_error(lambda: cloudfront.get_distribution(Id=dist_id), *no_distribution)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
