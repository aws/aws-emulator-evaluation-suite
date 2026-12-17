"""deploy-distribution-forwarded-values-without-ttls-reads-schema-default-ttls."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-distribution-forwarded-values-without-ttls-reads-schema-default-ttls"
GROUP = "deploy"
SERVICES = ["cloudformation", "cloudfront"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset(
    {
        "CREATE_COMPLETE",
        "CREATE_FAILED",
        "ROLLBACK_COMPLETE",
        "ROLLBACK_FAILED",
        "DELETE_COMPLETE",
        "DELETE_FAILED",
        "UPDATE_COMPLETE",
        "UPDATE_ROLLBACK_COMPLETE",
        "UPDATE_FAILED",
        "UPDATE_ROLLBACK_FAILED",
        "IMPORT_COMPLETE",
        "IMPORT_ROLLBACK_COMPLETE",
        "IMPORT_ROLLBACK_FAILED",
    }
)


_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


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
    if status.endswith("_IN_PROGRESS") and status not in (
        "DELETE_IN_PROGRESS",
        "REVIEW_IN_PROGRESS",
    ):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(
        cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"}, deadline - time.monotonic()
    )
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [
            i
            for i, e in enumerate(events)
            if e.get("PhysicalResourceId") == stack_id
            and e["ResourceStatus"] == "DELETE_IN_PROGRESS"
        ]
        failed = [
            (e["LogicalResourceId"], e.get("ResourceStatusReason"))
            for e in events[starts[-1] if starts else 0 :]
            if e["ResourceStatus"] == "DELETE_FAILED"
        ]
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
                "ValidationError",
                f"Stack with id {name} does not exist",
            ):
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


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"])
        for e in events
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


# ---- Check-specific ----

_SCHEMA_TTLS = {"MinTTL": 0, "DefaultTTL": 86400, "MaxTTL": 31536000}
_NO_DISTRIBUTION = ("NoSuchDistribution", "The specified distribution does not exist.")


def _distribution_template(origin_bucket, comment):
    """A disabled distribution on its own private bucket; the behaviour sets no TTL at all."""
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "OriginBucket": {
                    "Type": "AWS::S3::Bucket",
                    "Properties": {
                        "BucketName": origin_bucket,
                        "PublicAccessBlockConfiguration": {
                            "BlockPublicAcls": True,
                            "BlockPublicPolicy": True,
                            "IgnorePublicAcls": True,
                            "RestrictPublicBuckets": True,
                        },
                    },
                },
                "Cdn": {
                    "Type": "AWS::CloudFront::Distribution",
                    "Properties": {
                        "DistributionConfig": {
                            "Enabled": False,
                            "Comment": comment,
                            "PriceClass": "PriceClass_100",
                            "Origins": [
                                {
                                    "Id": "bucket-origin",
                                    "DomainName": {
                                        "Fn::GetAtt": ["OriginBucket", "RegionalDomainName"]
                                    },
                                    "S3OriginConfig": {"OriginAccessIdentity": ""},
                                }
                            ],
                            "DefaultCacheBehavior": {
                                "TargetOriginId": "bucket-origin",
                                "ViewerProtocolPolicy": "https-only",
                                "ForwardedValues": {"QueryString": True},
                            },
                        },
                    },
                },
            },
            "Outputs": {"CdnId": {"Value": {"Ref": "Cdn"}}},
        }
    )


def _seconds_for(ctx, cap_s):
    """``cap_s``, cut to what the runner still grants this check minus a teardown margin."""
    remaining = ctx.time_left()
    if remaining is None:
        return cap_s
    return max(30.0, min(cap_s, remaining - 90.0))


def _listed_ids(cloudfront):
    """Distribution ids over every ListDistributions page."""
    found, marker = [], ""
    while True:
        page = cloudfront.list_distributions(Marker=marker)["DistributionList"]
        found += [item["Id"] for item in page.get("Items", [])]
        if not page["IsTruncated"]:
            return found
        marker = page["NextMarker"]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation distribution whose ForwardedValues behaviour omits every TTL deploys.

    GetDistributionConfig then reads MinTTL 0, DefaultTTL 86400 and MaxTTL 31536000.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-cloudfront-distribution-defaultcachebehavior.html
    """
    cf = ctx.client("cloudformation")
    cloudfront = ctx.client("cloudfront")
    stack = ctx.unique_name("sim2real-cfnttl-")
    origin_bucket = ctx.unique_name("sim2real-cfnttl-o-").lower()

    stack_id = create_stack(ctx, cf, stack, _distribution_template(origin_bucket, stack))
    status = wait_stack(cf, stack_id, timeout_s=_seconds_for(ctx, 1200.0))
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    cdn_id = stack_outputs(cf, stack_id)["CdnId"]
    assert re.fullmatch(r"E[A-Z0-9]+", cdn_id), f"CdnId output is not a distribution id: {cdn_id!r}"

    # The Ref names a distribution an independent listing knows, polled since lists settle late.
    until(lambda: cdn_id in _listed_ids(cloudfront), bool, timeout_s=_seconds_for(ctx, 120.0))

    read = cloudfront.get_distribution_config(Id=cdn_id)["DistributionConfig"]
    behaviour = read["DefaultCacheBehavior"]
    ttls = {k: behaviour.get(k) for k in _SCHEMA_TTLS}
    assert ttls == _SCHEMA_TTLS, f"default cache behaviour TTLs {ttls!r}, expected {_SCHEMA_TTLS!r}"
    shape = (
        behaviour["TargetOriginId"],
        behaviour["ViewerProtocolPolicy"],
        behaviour["ForwardedValues"]["QueryString"],
        read["Comment"],
        read["Enabled"],
    )
    assert shape == ("bucket-origin", "https-only", True, stack, False), (
        f"(origin, viewer policy, query string, comment, enabled) read {shape!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: cloudfront.get_distribution_config(Id=cdn_id))
    expect_error(lambda: cloudfront.get_distribution_config(Id=cdn_id), *_NO_DISTRIBUTION)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
