"""deploy-distribution-oac-s3-origin-with-empty-s3originconfig-stores-empty-origin-access-identity."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-distribution-oac-s3-origin-with-empty-s3originconfig-stores-empty-origin-access-identity"
GROUP = "deploy"
SERVICES = ["cloudformation", "cloudfront", "s3"]

_CLOUDFRONT_ID = re.compile(r"E[A-Z0-9]{8,}")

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



# ---- The template and run(). ----

_GONE_DISTRIBUTION = ("NoSuchDistribution", "The specified distribution does not exist.")
_GONE_OAC = ("NoSuchOriginAccessControl", "The specified origin access control does not exist.")


def _distribution(comment, s3_origin_config):
    return {"Type": "AWS::CloudFront::Distribution", "Properties": {"DistributionConfig": {
        "Enabled": False,
        "Comment": comment,
        "PriceClass": "PriceClass_100",
        "Origins": [{
            "Id": "signed-bucket",
            "DomainName": {"Fn::GetAtt": ["Bucket", "RegionalDomainName"]},
            "OriginAccessControlId": {"Fn::GetAtt": ["Oac", "Id"]},
            "S3OriginConfig": s3_origin_config,
        }],
        "DefaultCacheBehavior": {
            "TargetOriginId": "signed-bucket",
            "ViewerProtocolPolicy": "https-only",
            "ForwardedValues": {"QueryString": False},
        },
    }}}


def _stack_body(bucket, oac_name, bare_comment, explicit_comment):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Bucket": {"Type": "AWS::S3::Bucket", "Properties": {
                "BucketName": bucket,
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True, "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
                },
            }},
            "Oac": {"Type": "AWS::CloudFront::OriginAccessControl", "Properties": {
                "OriginAccessControlConfig": {
                    "Name": oac_name,
                    "Description": "signs requests to the stack bucket",
                    "OriginAccessControlOriginType": "s3",
                    "SigningBehavior": "always",
                    "SigningProtocol": "sigv4",
                },
            }},
            "BareDistribution": _distribution(bare_comment, {}),
            "ExplicitDistribution": _distribution(explicit_comment, {"OriginAccessIdentity": ""}),
        },
        "Outputs": {
            "BareId": {"Value": {"Ref": "BareDistribution"}},
            "ExplicitId": {"Value": {"Ref": "ExplicitDistribution"}},
            "OacId": {"Value": {"Fn::GetAtt": ["Oac", "Id"]}},
            "OriginHost": {"Value": {"Fn::GetAtt": ["Bucket", "RegionalDomainName"]}},
        },
    })


def _time_for(ctx, cap_s):
    """``cap_s``, or less when the runner leaves this check less time (a minute held back)."""
    left = ctx.time_left()
    return cap_s if left is None else max(30.0, min(cap_s, left - 60.0))


def _listed_ids(cloudfront, op, key):
    """Every Id that a Marker-paged CloudFront listing returns under ``key``."""
    ids, marker = [], None
    while True:
        page = getattr(cloudfront, op)(**({"Marker": marker} if marker else {}))[key]
        ids += [item["Id"] for item in page.get("Items", [])]
        if not page.get("IsTruncated"):
            return ids
        marker = page["NextMarker"]


def _comparable(config):
    """A stored DistributionConfig without the members each distribution sets for itself."""
    return {k: v for k, v in config.items() if k not in ("CallerReference", "Comment")}


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack distribution with an OAC S3 origin and S3OriginConfig {} deploys with identity ''.

    It stores the same config as the explicit '' form: the empty OriginAccessIdentity and the OAC id.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-cloudfront-distribution-s3originconfig.html
    """
    cf = ctx.client("cloudformation")
    cloudfront = ctx.client("cloudfront")
    s3 = ctx.client("s3")
    stack = ctx.unique_name("sim2real-oacempty-")
    bucket = ctx.unique_name("sim2real-oacempty-src-").lower()
    oac_name = ctx.unique_name("sim2real-oacempty-oac-")
    bare_comment = f"{stack} bare"
    explicit_comment = f"{stack} explicit"

    stack_id = create_stack(ctx, cf, stack,
                            _stack_body(bucket, oac_name, bare_comment, explicit_comment))
    status = wait_stack(cf, stack_id, timeout_s=_time_for(ctx, 1200.0))
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    for key in ("OacId", "BareId", "ExplicitId"):
        assert _CLOUDFRONT_ID.fullmatch(out.get(key) or ""), (
            f"stack output {key} is not a CloudFront id: {len(out.get(key) or '')} chars")
    oac_id = out["OacId"]

    listed = until(lambda: _listed_ids(cloudfront, "list_origin_access_controls",
                                       "OriginAccessControlList"),
                   lambda ids: oac_id in ids)
    assert oac_id in listed, f"ListOriginAccessControls does not hold the stack OAC ({len(listed)})"
    oac = cloudfront.get_origin_access_control_config(Id=oac_id)["OriginAccessControlConfig"]
    got_oac = {k: oac.get(k) for k in ("Name", "OriginAccessControlOriginType",
                                       "SigningBehavior", "SigningProtocol")}
    want_oac = {"Name": oac_name, "OriginAccessControlOriginType": "s3",
                "SigningBehavior": "always", "SigningProtocol": "sigv4"}
    assert got_oac == want_oac, f"stack OAC reads {got_oac!r}, expected {want_oac!r}"

    ids = until(lambda: _listed_ids(cloudfront, "list_distributions", "DistributionList"),
                lambda found: {out["BareId"], out["ExplicitId"]} <= set(found))
    assert {out["BareId"], out["ExplicitId"]} <= set(ids), "a stack distribution is not listed"

    bare = cloudfront.get_distribution_config(Id=out["BareId"])["DistributionConfig"]
    explicit = cloudfront.get_distribution_config(Id=out["ExplicitId"])["DistributionConfig"]
    for name, config, comment in (("bare", bare, bare_comment),
                                  ("explicit", explicit, explicit_comment)):
        origins = [(o["Id"], o["DomainName"], o["OriginAccessControlId"],
                    o["S3OriginConfig"]["OriginAccessIdentity"])
                   for o in config["Origins"]["Items"]]
        want = [("signed-bucket", out["OriginHost"], oac_id, "")]
        assert origins == want, f"{name} distribution origins {origins!r}, expected {want!r}"
        assert (config["Comment"], config["Enabled"]) == (comment, False), (
            f"{name} Comment/Enabled {(config['Comment'], config['Enabled'])!r}"
        )
    assert _comparable(bare) == _comparable(explicit), (
        f"S3OriginConfig {{}} stored {_comparable(bare)!r}; "
        f"the explicit '' form stored {_comparable(explicit)!r}"
    )
    s3.head_bucket(Bucket=bucket)

    delete_stack(cf, stack_id)
    for dist_id in (out["BareId"], out["ExplicitId"]):
        expect_error(lambda d=dist_id: cloudfront.get_distribution_config(Id=d),
                     *_GONE_DISTRIBUTION)
    expect_error(lambda: cloudfront.get_origin_access_control_config(Id=oac_id), *_GONE_OAC)
    until_raises(lambda: s3.head_bucket(Bucket=bucket))
    expect_error(lambda: s3.head_bucket(Bucket=bucket), "404", "Not Found")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
