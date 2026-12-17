"""lambda-oac-origin-forbidden-until-resource-policy-grants-cloudfront."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-oac-origin-forbidden-until-resource-policy-grants-cloudfront"
GROUP = "security"
SERVICES = ["cloudfront", "lambda", "logs"]

#: AWS-managed cache policy that disables caching, so every viewer GET reaches the origin.
CACHING_DISABLED_POLICY_ID = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"
#: AWS-managed origin request policy name; a forwarded viewer Host would break the sigv4 signature.
EXCEPT_HOST_POLICY_NAME = "Managed-AllViewerExceptHostHeader"

#: The function URL's refusal when its resource policy does not grant the signing caller.
FORBIDDEN_MESSAGE = (
    "Forbidden. Invoking a Function URL requires both the lambda:InvokeFunctionUrl and "
    "lambda:InvokeFunction permissions. For troubleshooting, see: "
    "https://docs.aws.amazon.com/lambda/latest/dg/urls-auth.html"
)

DEPLOY_WAIT_S = 1500.0
GRANT_WAIT_S = 300.0
LOG_WAIT_S = 180.0
CLEANUP_WAIT_S = 1500.0

_TAG = {"Key": "check", "Value": "oac-lambda-grant"}

_HANDLER = '''\
import json
import os


def handler(event, context):
    params = event.get("queryStringParameters") or {}
    probe = params.get("probe", "")
    print(json.dumps({"served_probe": probe}))
    return {
        "statusCode": 200,
        "headers": {"content-type": "application/json"},
        "body": json.dumps({
            "owner": os.environ["OWNER_TOKEN"],
            "probe": probe,
            "via_cdn": "x-amz-cf-id" in event.get("headers", {}),
        }),
    }
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where any failure but the named not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _budget(ctx, cap_s: float, floor_s: float = 60.0) -> float:
    """A wait bounded by the runner's remaining time, never below ``floor_s``."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - 60.0))


def _poll(probe, done, *, budget_s: float, interval_s: float, what: str):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = probe()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s:.0f}s waiting for {what}; last {value!r}")
        time.sleep(interval_s)


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("index.py", source)
    return buf.getvalue()


def _origin_request_policy_id(cf, name: str) -> str:
    marker = None
    while True:
        kwargs = {"Type": "managed"}
        if marker:
            kwargs["Marker"] = marker
        page = cf.list_origin_request_policies(**kwargs)["OriginRequestPolicyList"]
        for item in page.get("Items", []):
            if item["OriginRequestPolicy"]["OriginRequestPolicyConfig"]["Name"] == name:
                return item["OriginRequestPolicy"]["Id"]
        marker = page.get("NextMarker")
        if not marker:
            raise AssertionError(f"managed origin request policy {name!r} is not listed")


def _wait_deployed(cf, dist_id: str, budget_s: float) -> str:
    """Poll until the distribution reads Deployed; return the ETag of that read."""
    seen = {}

    def status() -> str:
        got = cf.get_distribution(Id=dist_id)
        seen["etag"] = got["ETag"]
        return got["Distribution"]["Status"]

    # poll-interval: a distribution deploy takes minutes; 15 s keeps the read count small.
    _poll(status, lambda s: s == "Deployed", budget_s=budget_s, interval_s=15.0,
          what="distribution to reach Deployed")
    return seen["etag"]


def _remove_distribution(cf, dist_id: str) -> None:
    """Disable, wait for the disabled config to deploy, delete, then read it gone."""
    got = cf.get_distribution_config(Id=dist_id)
    config, etag = got["DistributionConfig"], got["ETag"]
    if config["Enabled"]:
        config["Enabled"] = False
        cf.update_distribution(Id=dist_id, IfMatch=etag, DistributionConfig=config)
    etag = _wait_deployed(cf, dist_id, CLEANUP_WAIT_S)
    cf.delete_distribution(Id=dist_id, IfMatch=etag)

    def gone() -> bool:
        try:
            cf.get_distribution(Id=dist_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchDistribution":
                return True
            raise
        return False

    _poll(gone, bool, budget_s=300.0, interval_s=2.0, what="the deleted distribution to read absent")


def _remove_oac(cf, oac_id: str) -> None:
    """Delete the OAC once no distribution still holds it (bounded backoff on InUse)."""
    delay = 2.0
    for attempt in range(8):
        etag = cf.get_origin_access_control(Id=oac_id)["ETag"]
        try:
            cf.delete_origin_access_control(Id=oac_id, IfMatch=etag)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "OriginAccessControlInUse" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _log_hits(logs, group: str, token: str) -> list:
    """Every message in ``group`` containing ``token``; none while the group does not exist."""
    messages: list = []
    kwargs = {"logGroupName": group, "filterPattern": f'"{token}"'}
    while True:
        try:
            page = logs.filter_log_events(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return messages
            raise
        messages.extend(e["message"] for e in page["events"])
        if not page.get("nextToken"):
            return messages
        kwargs["nextToken"] = page["nextToken"]


@tags(
    "axis:rejection",
    "cap:c3",
    "cap:c7",
    "concern:data-plane",
    "concern:e2e",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """An OAC-signed function URL origin answers a viewer 403 Forbidden without invoking the
    function until its resource policy grants cloudfront.amazonaws.com for that distribution;
    after AddPermission the same viewer GET is served 200 by the function.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-restricting-access-to-lambda.html
    """
    cf = ctx.client("cloudfront")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    account = ctx.client("sts").get_caller_identity()["Account"]

    owner = ctx.unique_name("owner-")
    denied_probe = ctx.unique_name("deny-")
    fn_name = ctx.unique_name("oacgrant-fn-")
    group = f"/aws/lambda/{fn_name}"

    role_name = ctx.unique_name("oacgrant-role-")
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[_TAG],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{account}:role/{re.escape(role_name)}", role["Arn"]), (
        f"role ARN has an unexpected shape: {role['Arn']!r}"
    )
    partition = role["Arn"].split(":")[1]
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="write-own-logs",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": [
                    f"arn:{partition}:logs:{ctx.region}:{account}:log-group:{group}",
                    f"arn:{partition}:logs:{ctx.region}:{account}:log-group:{group}:*",
                ],
            }],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="write-own-logs"),
        "NoSuchEntity"))

    # Registered before the function exists so it runs after the function's delete.
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))

    def create_function():
        try:
            return lam.create_function(
                FunctionName=fn_name, Runtime="python3.13", Role=role["Arn"],
                Handler="index.handler", Code={"ZipFile": _zip(_HANDLER)}, Timeout=10,
                Environment={"Variables": {"OWNER_TOKEN": owner}},
                Tags={_TAG["Key"]: _TAG["Value"]},
            )
        except ClientError as exc:
            # A just-created execution role is reported as not assumable until IAM propagates.
            if exc.response["Error"]["Code"] == "InvalidParameterValueException":
                return None
            raise

    created = _poll(create_function, lambda r: r is not None, budget_s=_budget(ctx, 120.0),
                    interval_s=2.0, what="CreateFunction to accept the new role")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:[^:]+:lambda:{ctx.region}:{account}:function:{re.escape(fn_name)}",
                        created["FunctionArn"]), (
        f"function ARN has an unexpected shape: {created['FunctionArn']!r}"
    )
    _poll(lambda: lam.get_function_configuration(FunctionName=fn_name)["State"],
          lambda s: s == "Active", budget_s=_budget(ctx, 180.0), interval_s=2.0,
          what="the function to become Active")

    url_config = lam.create_function_url_config(FunctionName=fn_name, AuthType="AWS_IAM")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function_url_config(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    match = re.fullmatch(r"https://([a-z0-9]+\.lambda-url\.[^/]+)/", url_config["FunctionUrl"])
    assert match, f"FunctionUrl has an unexpected shape: {url_config['FunctionUrl']!r}"
    origin_host = match.group(1)
    assert url_config["AuthType"] == "AWS_IAM", f"AuthType echoed {url_config['AuthType']!r}"

    # The function carries no resource-based policy at all before the grant.
    no_policy = _error(lambda: lam.get_policy(FunctionName=fn_name))
    assert no_policy == ("ResourceNotFoundException",
                         "The resource you requested does not exist."), (
        f"expected the function to have no resource policy, got {no_policy!r}"
    )

    oac = cf.create_origin_access_control(OriginAccessControlConfig={
        "Name": ctx.unique_name("oacgrant-"),
        "Description": "OAC signing requests to a function URL",
        "OriginAccessControlOriginType": "lambda",
        "SigningBehavior": "always",
        "SigningProtocol": "sigv4",
    })["OriginAccessControl"]
    oac_id = oac["Id"]
    ctx.on_cleanup(_teardown(lambda: _remove_oac(cf, oac_id), "NoSuchOriginAccessControl"))
    assert re.fullmatch(r"E[A-Z0-9]{8,20}", oac_id), f"OAC id has an unexpected shape: {oac_id!r}"

    orp_id = _origin_request_policy_id(cf, EXCEPT_HOST_POLICY_NAME)
    dist = cf.create_distribution_with_tags(DistributionConfigWithTags={
        "DistributionConfig": {
            "CallerReference": ctx.unique_name("oacgrant-ref-"),
            "Comment": "function URL origin signed by an OAC",
            "Enabled": True,
            "Origins": {"Quantity": 1, "Items": [{
                "Id": "fnurl",
                "DomainName": origin_host,
                "OriginAccessControlId": oac_id,
                "CustomOriginConfig": {
                    "HTTPPort": 80, "HTTPSPort": 443, "OriginProtocolPolicy": "https-only",
                    "OriginSslProtocols": {"Quantity": 1, "Items": ["TLSv1.2"]},
                },
            }]},
            "DefaultCacheBehavior": {
                "TargetOriginId": "fnurl",
                "ViewerProtocolPolicy": "https-only",
                "CachePolicyId": CACHING_DISABLED_POLICY_ID,
                "OriginRequestPolicyId": orp_id,
            },
            # Not caching the 403 lets the same path be served by the origin right after the grant.
            "CustomErrorResponses": {"Quantity": 1, "Items": [
                {"ErrorCode": 403, "ErrorCachingMinTTL": 0}]},
        },
        "Tags": {"Items": [_TAG]},
    })["Distribution"]
    dist_id = dist["Id"]
    ctx.on_cleanup(_teardown(lambda: _remove_distribution(cf, dist_id), "NoSuchDistribution"))
    assert re.fullmatch(r"E[A-Z0-9]{8,20}", dist_id), f"distribution id shape: {dist_id!r}"
    dist_arn = dist["ARN"]
    assert re.fullmatch(rf"arn:[^:]+:cloudfront::{account}:distribution/{dist_id}", dist_arn), (
        f"distribution ARN has an unexpected shape: {dist_arn!r}"
    )

    _wait_deployed(cf, dist_id, _budget(ctx, DEPLOY_WAIT_S))
    cdn_base = ctx.endpoint_url(dist["DomainName"])
    session = requests.Session()

    def viewer_get(probe: str):
        try:
            return session.get(f"{cdn_base}/?probe={probe}", timeout=20, verify=ctx.http_verify)
        except requests.RequestException as exc:  # edge name not resolvable yet
            return exc

    denied = _poll(lambda: viewer_get(denied_probe),
                   lambda r: isinstance(r, requests.Response) and r.status_code not in (502, 503, 504),
                   budget_s=_budget(ctx, 300.0), interval_s=2.0,
                   what="a viewer answer from the deployed distribution")
    assert denied.status_code == 403, (
        f"without a resource policy the viewer GET must be refused 403, got "
        f"{denied.status_code} {denied.text[:200]!r}"
    )
    assert denied.json() == {"Message": FORBIDDEN_MESSAGE}, (
        f"expected the function URL's Forbidden body, got {denied.text[:600]!r}"
    )
    assert owner not in denied.text, f"the refused GET carried the function's body: {denied.text!r}"
    assert "x-amz-cf-id" in {k.lower() for k in denied.headers}, (
        f"the refusal must be relayed by the distribution; headers {dict(denied.headers)!r}"
    )

    url_grant = json.loads(lam.add_permission(
        FunctionName=fn_name, StatementId="cdn-invoke-url", Action="lambda:InvokeFunctionUrl",
        Principal="cloudfront.amazonaws.com", SourceArn=dist_arn,
    )["Statement"])
    fn_grant = json.loads(lam.add_permission(
        FunctionName=fn_name, StatementId="cdn-invoke", Action="lambda:InvokeFunction",
        Principal="cloudfront.amazonaws.com", SourceArn=dist_arn,
    )["Statement"])
    for grant, action in ((url_grant, "lambda:InvokeFunctionUrl"), (fn_grant, "lambda:InvokeFunction")):
        assert grant["Action"] == action and grant["Principal"] == {
            "Service": "cloudfront.amazonaws.com"}, f"unexpected statement {grant!r}"
        assert grant["Condition"] == {"ArnLike": {"AWS:SourceArn": dist_arn}}, (
            f"the grant must be scoped to this distribution, got {grant['Condition']!r}"
        )
    stored = json.loads(lam.get_policy(FunctionName=fn_name)["Policy"])
    sids = sorted(s["Sid"] for s in stored["Statement"])
    assert sids == ["cdn-invoke", "cdn-invoke-url"], f"stored statements {sids!r}"

    attempt = {"n": 0, "probe": "", "issued": 0.0}

    def granted_get():
        attempt["n"] += 1
        attempt["probe"] = f"{owner}-grant-{attempt['n']}"
        attempt["issued"] = time.monotonic()
        return viewer_get(attempt["probe"])

    # The new resource policy takes a moment to apply; until then the origin still refuses.
    served = _poll(granted_get,
                   lambda r: isinstance(r, requests.Response) and r.status_code == 200,
                   budget_s=_budget(ctx, GRANT_WAIT_S), interval_s=2.0,
                   what="the viewer GET to be served after the grant")
    body = served.json()
    assert body == {"owner": owner, "probe": attempt["probe"], "via_cdn": True}, (
        f"expected this function's body for probe {attempt['probe']!r} via CloudFront, got {body!r}"
    )

    # Positive control on the same wiring: L runs from issuing the served GET to its log line.
    origin = attempt["issued"]
    _poll(lambda: _log_hits(logs, group, attempt["probe"]), bool,
          budget_s=_budget(ctx, LOG_WAIT_S), interval_s=2.0,
          what="the served request's log line")
    latency = time.monotonic() - origin

    # Calibrated window: no API reports a withheld invocation, so absence is read for at least 3L
    # after the served GET was issued; the refused GET was issued earlier still.
    deadline = origin + max(30.0, 3 * latency)
    seen: list = []
    while True:
        seen.extend(_log_hits(logs, group, denied_probe))
        if time.monotonic() >= deadline:
            break
        time.sleep(2.0)
    assert seen == [], f"the refused request invoked the function: {seen!r}"

    # Second observable: across the whole log group, the function ran exactly once, for the
    # served probe, so no request before the grant reached the handler.
    served_lines = [json.loads(m)["served_probe"]
                    for m in _log_hits(logs, group, "served_probe")]
    assert served_lines == [attempt["probe"]], (
        f"expected only the served probe {attempt['probe']!r} in the handler's log, got {served_lines!r}"
    )
    starts = _log_hits(logs, group, "START RequestId")
    assert len(starts) == 1, f"expected exactly one invocation START line, got {starts!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
