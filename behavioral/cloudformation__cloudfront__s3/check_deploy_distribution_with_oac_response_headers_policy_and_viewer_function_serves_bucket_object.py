"""deploy-distribution-with-oac-response-headers-policy-and-viewer-function-serves-bucket-object."""
from __future__ import annotations

import json
import re
import secrets
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-distribution-with-oac-response-headers-policy-and-viewer-function-serves-bucket-object"
GROUP = "deploy"
SERVICES = ["cloudformation", "cloudfront", "s3"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
#: A distribution delete disables it, waits for the edges, then deletes; within the cleanup budget.
_DELETE_BUDGET_S = 1500.0
#: A distribution takes minutes to deploy; this only stops a hung poll.
_STACK_WAIT_S = 900.0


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


#: A new distribution can take minutes to serve from every edge; this only stops a hung poll.
_SERVE_WAIT_S = 600.0
_KEY, _BODY = "probe.txt", b"served through the distribution\n"
_HEADER = "x-sim-served-by"
_GATE = "x-sim-gate"
_DIST_ID_RE = re.compile(r"^E[0-9A-Z]{12,13}$")
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_OAC_ID_RE = re.compile(r"^E[0-9A-Z]{12,13}$")
_NO_DIST = ("NoSuchDistribution", "The specified distribution does not exist.")
_NO_FUNCTION = ("NoSuchFunctionExists", "The specified function does not exist.")
_NO_BUCKET = ("NoSuchBucket", "The specified bucket does not exist")
_NO_OAC = ("NoSuchOriginAccessControl", "The specified origin access control does not exist.")
_NO_HEADERS = ("NoSuchResponseHeadersPolicy",
               "The specified response headers policy does not exist.")
_NO_CACHE = ("NoSuchCachePolicy", "The specified cache policy does not exist.")
_DIRECT_REFUSED = 403

#: A viewer-request function that answers 403 unless the request carries the run's gate value.
_FUNCTION_CODE = """function handler(event) {
    var gate = event.request.headers['%s'];
    if (!gate || gate.value !== '%s') {
        return { statusCode: 403, statusDescription: 'Forbidden' };
    }
    return event.request;
}
"""


def _wait_s(ctx, cap_s):
    """A wait's timeout: ``cap_s`` bounded by the check's remaining time, never below 30 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(30.0, min(cap_s, left - 30.0))


def _template(bucket, names, gate, header_value):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Origin": {"Type": "AWS::S3::Bucket", "Properties": {
                "BucketName": bucket,
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True, "BlockPublicPolicy": True,
                    "IgnorePublicAcls": True, "RestrictPublicBuckets": True,
                },
            }},
            "Oac": {"Type": "AWS::CloudFront::OriginAccessControl", "Properties": {
                "OriginAccessControlConfig": {
                    "Name": names["oac"],
                    "OriginAccessControlOriginType": "s3",
                    "SigningBehavior": "always",
                    "SigningProtocol": "sigv4",
                },
            }},
            "Headers": {"Type": "AWS::CloudFront::ResponseHeadersPolicy", "Properties": {
                "ResponseHeadersPolicyConfig": {
                    "Name": names["headers"],
                    "CustomHeadersConfig": {"Items": [
                        {"Header": _HEADER, "Value": header_value, "Override": True},
                    ]},
                },
            }},
            "Gate": {"Type": "AWS::CloudFront::Function", "Properties": {
                "Name": names["function"],
                "AutoPublish": True,
                "FunctionConfig": {"Comment": "gate on a request header",
                                   "Runtime": "cloudfront-js-2.0"},
                "FunctionCode": _FUNCTION_CODE % (_GATE, gate),
            }},
            "Caching": {"Type": "AWS::CloudFront::CachePolicy", "Properties": {
                "CachePolicyConfig": {
                    "Name": names["cache"],
                    "MinTTL": 0, "DefaultTTL": 0, "MaxTTL": 0,
                    "ParametersInCacheKeyAndForwardedToOrigin": {
                        "EnableAcceptEncodingGzip": False,
                        "HeadersConfig": {"HeaderBehavior": "none"},
                        "CookiesConfig": {"CookieBehavior": "none"},
                        "QueryStringsConfig": {"QueryStringBehavior": "none"},
                    },
                },
            }},
            "Dist": {"Type": "AWS::CloudFront::Distribution", "Properties": {
                "DistributionConfig": {
                    "Enabled": True,
                    "Comment": "bucket behind origin access control",
                    "PriceClass": "PriceClass_100",
                    "Origins": [{
                        "Id": "bucket",
                        "DomainName": {"Fn::GetAtt": ["Origin", "RegionalDomainName"]},
                        "OriginAccessControlId": {"Fn::GetAtt": ["Oac", "Id"]},
                        "S3OriginConfig": {"OriginAccessIdentity": ""},
                    }],
                    "DefaultCacheBehavior": {
                        "TargetOriginId": "bucket",
                        "ViewerProtocolPolicy": "https-only",
                        "CachePolicyId": {"Ref": "Caching"},
                        "ResponseHeadersPolicyId": {"Ref": "Headers"},
                        "FunctionAssociations": [{
                            "EventType": "viewer-request",
                            "FunctionARN": {"Fn::GetAtt": ["Gate", "FunctionARN"]},
                        }],
                    },
                },
            }},
            "Access": {"Type": "AWS::S3::BucketPolicy", "Properties": {
                "Bucket": {"Ref": "Origin"},
                "PolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow",
                    "Principal": {"Service": "cloudfront.amazonaws.com"},
                    "Action": "s3:GetObject",
                    "Resource": {"Fn::Sub": "${Origin.Arn}/*"},
                    "Condition": {"StringEquals": {"AWS:SourceArn": {"Fn::Sub":
                        "arn:${AWS::Partition}:cloudfront::${AWS::AccountId}:distribution/${Dist}"
                    }}},
                }]},
            }},
        },
        "Outputs": {
            "DistId": {"Value": {"Ref": "Dist"}},
            "DistDomain": {"Value": {"Fn::GetAtt": ["Dist", "DomainName"]}},
            "FunctionArn": {"Value": {"Fn::GetAtt": ["Gate", "FunctionARN"]}},
            "HeadersId": {"Value": {"Ref": "Headers"}},
            "CacheId": {"Value": {"Ref": "Caching"}},
            "OacId": {"Value": {"Fn::GetAtt": ["Oac", "Id"]}},
        },
    })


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


def _tls(verify):
    """The TLS context for ``ctx.http_verify``: the default store, a trust bundle, or none."""
    if verify is False:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _get(url, headers, verify):
    """``(status, body, response headers lower-cased)`` of one GET; a refused one included."""
    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=20, context=_tls(verify)) as resp:
            return resp.status, resp.read(), {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), {k.lower(): v for k, v in exc.headers.items()}


def _serve_until(ctx, url, headers, done):
    """Poll GET ``url`` every 2 s until ``done(answer)``; deployment reaches edges gradually."""
    deadline = time.monotonic() + _wait_s(ctx, _SERVE_WAIT_S)
    while True:
        try:
            answer = _get(url, headers, ctx.http_verify)
        except (urllib.error.URLError, OSError) as exc:
            answer = (None, repr(exc).encode(), {})
        if done(answer):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"GET {url} still answers {answer[0]!r} {answer[1][:200]!r}")
        time.sleep(2)


# A request header the viewer-request function checks keeps the served object unreadable without it.
@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy",
      "concern:representation", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A stack's OAC bucket origin, headers policy and viewer function serve an object over HTTPS.

    GetAtt FunctionARN is the function's ARN; the distribution config carries the policy and the
    association; a gated GET returns the object with the custom header; the stack delete removes all.
    """
    cf = ctx.client("cloudformation")
    cloudfront = ctx.client("cloudfront")
    s3 = ctx.client("s3")
    stack = ctx.unique_name("sim2real-xsvc-cfserve-")
    bucket = ctx.unique_name("sim2real-xsvc-cfserve-")
    names = {k: ctx.unique_name(f"sim2real-xsvc-cfserve-{k}-")
             for k in ("oac", "headers", "function", "cache")}
    gate = secrets.token_hex(16)
    header_value = secrets.token_hex(8)

    stack_id = create_stack(ctx, cf, stack, _template(bucket, names, gate, header_value))
    status = wait_stack(cf, stack_id, timeout_s=_wait_s(ctx, _STACK_WAIT_S))
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    function_arn = f"arn:{partition}:cloudfront::{ctx.account}:function/{names['function']}"
    assert out["FunctionArn"] == function_arn, f"GetAtt FunctionARN {out['FunctionArn']!r}"
    dist_id = out["DistId"]
    assert _DIST_ID_RE.match(dist_id), f"distribution Ref {dist_id!r}"
    assert _UUID_RE.match(out["HeadersId"]), f"response headers policy Ref {out['HeadersId']!r}"
    assert _OAC_ID_RE.match(out["OacId"]), f"origin access control id {out['OacId']!r}"
    assert _UUID_RE.match(out["CacheId"]), f"cache policy Ref {out['CacheId']!r}"

    live = cloudfront.describe_function(Name=names["function"], Stage="LIVE")
    meta = live["FunctionSummary"]["FunctionMetadata"]
    assert (meta["FunctionARN"], meta["Stage"]) == (function_arn, "LIVE"), f"function {meta!r}"

    config = cloudfront.get_distribution_config(Id=dist_id)["DistributionConfig"]
    behavior = config["DefaultCacheBehavior"]
    assert behavior.get("ResponseHeadersPolicyId") == out["HeadersId"], (
        f"distribution ResponseHeadersPolicyId {behavior.get('ResponseHeadersPolicyId')!r}"
    )
    associations = behavior["FunctionAssociations"]
    assert associations == {"Quantity": 1, "Items": [
        {"FunctionARN": function_arn, "EventType": "viewer-request"}]}, (
        f"distribution FunctionAssociations {associations!r}"
    )
    origin = config["Origins"]["Items"][0]
    assert origin["OriginAccessControlId"] == out["OacId"], f"origin {origin!r}"
    oac = cloudfront.get_origin_access_control(Id=out["OacId"])["OriginAccessControl"]
    assert oac["OriginAccessControlConfig"]["Name"] == names["oac"], f"OAC {oac!r}"
    policy = cloudfront.get_response_headers_policy(Id=out["HeadersId"])["ResponseHeadersPolicy"]
    custom = policy["ResponseHeadersPolicyConfig"]["CustomHeadersConfig"]
    assert custom == {"Quantity": 1, "Items": [
        {"Header": _HEADER, "Value": header_value, "Override": True}]}, f"custom headers {custom!r}"

    s3.put_object(Bucket=bucket, Key=_KEY, Body=_BODY, ContentType="text/plain")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=_KEY), "NoSuchBucket"))
    direct = ctx.s3_object_url(f"https://{bucket}.s3.{ctx.region}.amazonaws.com/{_KEY}",
                               bucket, _KEY)
    refused = _get(direct, {}, ctx.http_verify)[0]
    assert refused == _DIRECT_REFUSED, f"unsigned direct GET of the object answered {refused!r}"

    base, route = ctx.endpoint_route(out["DistDomain"])
    url = f"{base.rstrip('/')}/{_KEY}"
    served = _serve_until(ctx, url, {**route, _GATE: gate}, lambda a: a[0] == 200)
    assert served[1] == _BODY, f"served body {served[1]!r}"
    assert served[2].get(_HEADER) == header_value, (
        f"{_HEADER} on the served object: {served[2].get(_HEADER)!r}"
    )
    status = _get(url, dict(route), ctx.http_verify)[0]
    assert status == 403, f"a GET without the gate header answered {status!r}"

    s3.delete_object(Bucket=bucket, Key=_KEY)
    delete_stack(cf, stack_id)
    expect_error(lambda: cloudfront.get_distribution(Id=dist_id), *_NO_DIST)
    expect_error(lambda: cloudfront.describe_function(Name=names["function"]), *_NO_FUNCTION)
    expect_error(lambda: s3.get_bucket_location(Bucket=bucket), *_NO_BUCKET)
    expect_error(lambda: cloudfront.get_origin_access_control(Id=out["OacId"]), *_NO_OAC)
    expect_error(lambda: cloudfront.get_response_headers_policy(Id=out["HeadersId"]),
                 *_NO_HEADERS)
    expect_error(lambda: cloudfront.get_cache_policy(Id=out["CacheId"]), *_NO_CACHE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
