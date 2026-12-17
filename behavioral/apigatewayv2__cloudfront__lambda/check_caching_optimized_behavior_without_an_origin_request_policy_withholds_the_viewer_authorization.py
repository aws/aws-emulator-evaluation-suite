"""caching-optimized-behavior-without-an-origin-request-policy-withholds-the-viewer-authorization."""
from __future__ import annotations

import io
import json
import time
import zipfile
from urllib.parse import urlsplit

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "caching-optimized-behavior-without-an-origin-request-policy-withholds-the-viewer-authorization"
GROUP = "origin-request-policies"
SERVICES = ["apigatewayv2", "cloudfront", "lambda"]

# Managed policies, by their documented public ids.
CACHING_DISABLED = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"
CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"
ALL_VIEWER_EXCEPT_HOST = "b689b0a8-53d0-40ab-baf2-68738e2966ac"
_TAGS = [{"Key": "sim2real", "Value": "true"}]


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _poll(ctx, probe, done, *, cap_s, what):
    """probe() until done(result); reads first, then backs off from 2 s up to 20 s."""
    deadline = time.monotonic() + _budget_s(ctx, cap_s)
    delay, last = 2.0, None
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"{what}: the run budget ended first; not graded")
            raise AssertionError(f"{what} not reached within {cap_s}s; last {last!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)


def _deployed(ctx, cf, dist_id):
    _poll(ctx, lambda: cf.get_distribution(Id=dist_id)["Distribution"]["Status"],
          lambda s: s == "Deployed", cap_s=1500, what=f"distribution {dist_id} Deployed")


def _delete_distribution(ctx, cf, dist_id):
    """Disable, wait for the disabled config to deploy, delete; a distribution already gone is done."""
    try:
        got = cf.get_distribution_config(Id=dist_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchDistribution":
            return
        raise
    config = got["DistributionConfig"]
    if config["Enabled"]:
        config["Enabled"] = False
        cf.update_distribution(Id=dist_id, IfMatch=got["ETag"], DistributionConfig=config)
    _deployed(ctx, cf, dist_id)
    cf.delete_distribution(Id=dist_id, IfMatch=cf.get_distribution(Id=dist_id)["ETag"])


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` where a failed delete raises, unless the resource is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


_TRUST = json.dumps({"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]})
# Echoes what the origin received: the request path and the Authorization header, if any.
_HANDLER = """
import json
def handler(event, context):
    headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
    return {"statusCode": 200, "headers": {"Content-Type": "application/json"},
            "body": json.dumps({"path": event.get("rawPath"), "authorization": headers.get("authorization")})}
"""


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=180.0):
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _echo_api(ctx):
    """An HTTP API whose $default route proxies to an echo function; returns its ApiEndpoint."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    apigw = ctx.client("apigatewayv2")
    role = ctx.unique_name("sim2real-xsvc-cfauth-")[:64]
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_TRUST, Tags=_TAGS)["Role"]["Arn"]
    # No policy: the function writes no logs, so no log group outlives it.
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-xsvc-cfauth-fn-")[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("app.py", _HANDLER)
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(FunctionName=fn, Runtime="python3.13", Role=role_arn,
                                         Handler="app.handler", Code={"ZipFile": buf.getvalue()},
                                         Tags={"sim2real": "true"})["FunctionArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err["Message"] or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api = apigw.create_api(Name=ctx.unique_name("sim2real-xsvc-cfauth-api-"), ProtocolType="HTTP",
                           Target=fn_arn, Tags={"sim2real": "true"})
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_api(ApiId=api_id), "NotFoundException"))
    lam.add_permission(FunctionName=fn, StatementId="sim2real-http-api", Action="lambda:InvokeFunction",
                       Principal="apigateway.amazonaws.com",
                       SourceArn=f"arn:{fn_arn.split(':')[1]}:execute-api:{ctx.region}:{ctx.account}:{api_id}/*")
    return api["ApiEndpoint"]


def _api_distribution(ctx, api_endpoint, behavior, extra_behaviors=()):
    """A distribution whose only origin is the HTTP API's published host; returns its domain."""
    cf = ctx.client("cloudfront")
    parts = urlsplit(api_endpoint)
    assert parts.scheme == "https" and parts.hostname, f"ApiEndpoint is not an https URL: {api_endpoint!r}"
    dist = cf.create_distribution_with_tags(DistributionConfigWithTags={
        "DistributionConfig": {
            "CallerReference": ctx.unique_name("sim2real-cf-"),
            "Comment": "sim2real viewer authorization forwarding",
            "Enabled": True,
            "Origins": {"Quantity": 1, "Items": [{
                "Id": "api", "DomainName": parts.hostname,
                "CustomOriginConfig": {"HTTPPort": 80, "HTTPSPort": parts.port or 443,
                                       "OriginProtocolPolicy": "https-only",
                                       "OriginSslProtocols": {"Quantity": 1, "Items": ["TLSv1.2"]}},
            }]},
            "DefaultCacheBehavior": {"TargetOriginId": "api", "ViewerProtocolPolicy": "https-only",
                                     **behavior},
            "CacheBehaviors": {"Quantity": len(extra_behaviors), "Items": list(extra_behaviors)},
        },
        "Tags": {"Items": _TAGS},
    })["Distribution"]
    dist_id = dist["Id"]
    ctx.on_cleanup(lambda: _delete_distribution(ctx, cf, dist_id))
    _deployed(ctx, cf, dist_id)
    return dist["DomainName"]


def _edge_echo(ctx, domain, path, headers):
    """GET <path> through the edge until the origin's JSON echo for that path comes back."""
    url, route = ctx.endpoint_route(domain)

    def fetch():
        try:
            resp = requests.get(f"{url}{path}", headers={**headers, **route}, verify=ctx.http_verify, timeout=20)
        except requests.RequestException as exc:
            return exc
        try:
            return resp.status_code, resp.json()
        except ValueError:
            return resp.status_code, {"raw": resp.text[:200]}

    return _poll(ctx, fetch, lambda r: isinstance(r, tuple) and r[0] == 200 and r[1].get("path") == path,
                 cap_s=600, what=f"the origin's echo of {path} through the distribution")[1]


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A behavior with CachingOptimized and no origin request policy withholds the viewer's
    Authorization from the HTTP API origin, which a forwarding behavior on the same API receives."""
    api_endpoint = _echo_api(ctx)
    domain = _api_distribution(ctx, api_endpoint, {"CachePolicyId": CACHING_OPTIMIZED}, [{
        "PathPattern": "/fwd/*", "TargetOriginId": "api", "ViewerProtocolPolicy": "https-only",
        "CachePolicyId": CACHING_DISABLED, "OriginRequestPolicyId": ALL_VIEWER_EXCEPT_HOST,
    }])
    token = f"Bearer {ctx.unique_name('tok-')}"
    # Each request has its own path, so no answer can come from the edge cache of another.
    control_path = f"/fwd/{ctx.unique_name('probe-')}"
    control = _edge_echo(ctx, domain, control_path, {"Authorization": token})
    assert control.get("authorization") == token, (
        f"the forwarding behavior's origin received Authorization {control.get('authorization')!r}"
    )
    path = f"/{ctx.unique_name('probe-')}"
    seen = _edge_echo(ctx, domain, path, {"Authorization": token})
    assert seen.get("authorization") is None, (
        f"the origin received Authorization {seen.get('authorization')!r}; a behavior that forwards "
        "no viewer headers must withhold it"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
