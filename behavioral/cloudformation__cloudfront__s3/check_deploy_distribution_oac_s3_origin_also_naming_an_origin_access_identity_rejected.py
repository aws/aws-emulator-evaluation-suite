"""deploy-distribution-oac-s3-origin-also-naming-an-origin-access-identity-rejected."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-distribution-oac-s3-origin-also-naming-an-origin-access-identity-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "cloudfront", "s3"]

_CLOUDFRONT_ID = re.compile(r"E[A-Z0-9]{8,}")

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


# ---- The template and run(). ----

_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)
_SERVICE_ERROR = re.compile(
    r"^Invalid request provided: (?P<type>[A-Za-z:]+): (?P<message>.+) "
    r"\(Service: (?P<service>\w+), Status Code: (?P<status>\d+), Request ID: <id>\) "
    r"\(SDK Attempt Count: <n>\)$"
)
_REFUSAL = (
    "InvalidRequest",
    "AWS::CloudFront::Distribution",
    "CloudFront",
    "400",
    "Cannot use both Origin Access Control and Origin Access Identity on an origin",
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


def _stack_body(bucket, names, comment, identity):
    """Bucket, OAC, OAI and one disabled distribution whose S3 origin carries ``identity``."""
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "Bucket": {
                    "Type": "AWS::S3::Bucket",
                    "Properties": {
                        "BucketName": bucket,
                        "PublicAccessBlockConfiguration": {
                            "BlockPublicAcls": True,
                            "IgnorePublicAcls": True,
                            "BlockPublicPolicy": True,
                            "RestrictPublicBuckets": True,
                        },
                    },
                },
                "Oac": {
                    "Type": "AWS::CloudFront::OriginAccessControl",
                    "Properties": {
                        "OriginAccessControlConfig": {
                            "Name": names,
                            "OriginAccessControlOriginType": "s3",
                            "SigningBehavior": "always",
                            "SigningProtocol": "sigv4",
                        },
                    },
                },
                "Oai": {
                    "Type": "AWS::CloudFront::CloudFrontOriginAccessIdentity",
                    "Properties": {
                        "CloudFrontOriginAccessIdentityConfig": {"Comment": names},
                    },
                },
                "Distribution": {
                    "Type": "AWS::CloudFront::Distribution",
                    "Properties": {
                        "DistributionConfig": {
                            "Enabled": False,
                            "Comment": comment,
                            "PriceClass": "PriceClass_100",
                            "Origins": [
                                {
                                    "Id": "bucket-origin",
                                    "DomainName": {"Fn::GetAtt": ["Bucket", "RegionalDomainName"]},
                                    "OriginAccessControlId": {"Fn::GetAtt": ["Oac", "Id"]},
                                    "S3OriginConfig": {"OriginAccessIdentity": identity},
                                }
                            ],
                            "DefaultCacheBehavior": {
                                "TargetOriginId": "bucket-origin",
                                "ViewerProtocolPolicy": "https-only",
                                "ForwardedValues": {"QueryString": False},
                            },
                        },
                    },
                },
            },
            "Outputs": {
                "OacId": {"Value": {"Fn::GetAtt": ["Oac", "Id"]}},
                "OaiId": {"Value": {"Ref": "Oai"}},
                "OriginHost": {"Value": {"Fn::GetAtt": ["Bucket", "RegionalDomainName"]}},
                "DistributionId": {"Value": {"Ref": "Distribution"}},
            },
        }
    )


def _cap(ctx, cap_s):
    """The lesser of ``cap_s`` and the runner's remaining time for this check, minus 60 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(30.0, min(cap_s, left - 60.0))


def _commented(cloudfront, comment):
    """Ids of listed distributions whose Comment is ``comment``, over every Marker page."""
    hits, marker = [], None
    while True:
        page = cloudfront.list_distributions(**({"Marker": marker} if marker else {}))
        listing = page["DistributionList"]
        hits += [d["Id"] for d in listing.get("Items", []) if d.get("Comment") == comment]
        if not listing.get("IsTruncated"):
            return hits
        marker = listing["NextMarker"]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack OAC S3 origin whose S3OriginConfig also names an OAI fails InvalidRequest with
    CloudFront's "Cannot use both ..." refusal and rolls back; with OriginAccessIdentity '' the
    same stack deploys.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-cloudfront-distribution-s3originconfig.html
    """
    cf = ctx.client("cloudformation")
    cloudfront = ctx.client("cloudfront")
    s3 = ctx.client("s3")
    good_stack = ctx.unique_name("sim2real-oacpair-ok-")
    bad_stack = ctx.unique_name("sim2real-oacpair-no-")
    good_bucket = ctx.unique_name("sim2real-oacpair-ok-").lower()
    bad_bucket = ctx.unique_name("sim2real-oacpair-no-").lower()
    oai_path = {"Fn::Sub": "origin-access-identity/cloudfront/${Oai}"}

    # Both stacks start together; only the S3OriginConfig identity differs between them.
    good_id = create_stack(
        ctx, cf, good_stack, _stack_body(good_bucket, good_stack, good_stack, "")
    )
    bad_id = create_stack(
        ctx, cf, bad_stack, _stack_body(bad_bucket, bad_stack, bad_stack, oai_path)
    )

    status = wait_stack(cf, good_id, timeout_s=_cap(ctx, 1200.0))
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    out = stack_outputs(cf, good_id)
    for key in ("DistributionId", "OacId", "OaiId"):
        assert _CLOUDFRONT_ID.fullmatch(out.get(key) or ""), (
            f"stack output {key} is not a CloudFront id: {len(out.get(key) or '')} chars"
        )
    stored = cloudfront.get_distribution_config(Id=out["DistributionId"])["DistributionConfig"]
    origin = [
        (o["OriginAccessControlId"], o["S3OriginConfig"]["OriginAccessIdentity"])
        for o in stored["Origins"]["Items"]
    ]
    assert origin == [(out["OacId"], "")], f"control origin reads {origin!r}"

    status = wait_stack(cf, bad_id, timeout_s=_cap(ctx, 900.0))
    assert status == "ROLLBACK_COMPLETE", f"stack naming both access kinds ended {status!r}"
    events = stack_events(cf, bad_id)
    failed = [
        (e["LogicalResourceId"], e.get("ResourceStatusReason"))
        for e in events
        if e["ResourceStatus"] == "CREATE_FAILED" and e["LogicalResourceId"] != bad_stack
    ]
    assert [lid for lid, _ in failed] == ["Distribution"], (
        f"failed resources {[lid for lid, _ in failed]!r}, expected only the distribution"
    )
    text, handler_code = handler_reason(failed[0][1], ctx.account, bad_stack, bad_bucket)
    parsed = _SERVICE_ERROR.match(text)
    assert parsed is not None, f"not a CloudFront refusal: {text!r}"
    got = (handler_code, parsed["type"], parsed["service"], parsed["status"], parsed["message"])
    assert got == _REFUSAL, f"handler refusal {got!r}, expected {_REFUSAL!r}"
    left = _commented(cloudfront, bad_stack)
    assert left == [], f"the rolled-back stack left {len(left)} distribution(s) listed"
    until_raises(lambda: s3.head_bucket(Bucket=bad_bucket))
    expect_error(lambda: s3.head_bucket(Bucket=bad_bucket), "404", "Not Found")

    delete_stack(cf, bad_id)
    delete_stack(cf, good_id)
    until_raises(lambda: cloudfront.get_distribution_config(Id=out["DistributionId"]))
    expect_error(
        lambda: cloudfront.get_distribution_config(Id=out["DistributionId"]),
        "NoSuchDistribution",
        "The specified distribution does not exist.",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
