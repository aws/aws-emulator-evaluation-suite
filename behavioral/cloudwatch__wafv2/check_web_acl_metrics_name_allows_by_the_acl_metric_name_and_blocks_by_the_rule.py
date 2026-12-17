"""web-acl-metrics-name-allows-by-the-acl-metric-name-and-blocks-by-the-rule."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "web-acl-metrics-name-allows-by-the-acl-metric-name-and-blocks-by-the-rule"
GROUP = "metric-attribution"
SERVICES = ["cloudwatch", "wafv2"]

_SCOPE = "REGIONAL"
_ENFORCE_WAIT_S = 240.0
_METRIC_WAIT_S = 900.0
_ABSENT_HOLD_S = 90.0
_STEADY_READS = 3
_ALLOWED = 2
_BLOCK_BODY = '{"message":"Forbidden"}'


def _budget_s(ctx, cap_s: float, floor_s: float = 10.0) -> float:
    """A wait's length: cap_s, held inside the runner's remaining time, never below floor_s."""
    left = ctx.time_left()
    return cap_s if left is None else max(floor_s, min(cap_s, left - 30.0))


def _tls(verify):
    if verify is False:
        unverified = ssl.create_default_context()
        unverified.check_hostname = False
        unverified.verify_mode = ssl.CERT_NONE
        return unverified
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _get(ctx, url: str) -> tuple[int, str]:
    """(status, body) of a GET; an unreachable stage raises."""
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=20, context=_tls(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()
    except urllib.error.URLError as exc:
        raise AssertionError(f"the stage did not answer at {url}: {exc}") from exc


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _mock_stage(ctx) -> tuple[str, str]:
    """A REST API stage served by a MOCK integration, invocable only from the runner's CIDRs."""
    apigw = ctx.client("apigateway")
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": "*",
            "Action": "execute-api:Invoke",
            "Resource": "execute-api:/*",
            "Condition": {"IpAddress": {"aws:SourceIp": ctx.ingress_cidrs()}},
        }],
    }
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-wafmetric-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        policy=json.dumps(policy),
        tags={"sim2real": "cloudwatch__wafv2"},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = apigw.get_resources(restApiId=api_id)["items"][0]["id"]
    proxy = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="{proxy+}")["id"]
    for resource_id in (root, proxy):
        apigw.put_method(restApiId=api_id, resourceId=resource_id, httpMethod="ANY",
                         authorizationType="NONE")
        apigw.put_integration(restApiId=api_id, resourceId=resource_id, httpMethod="ANY",
                              type="MOCK",
                              requestTemplates={"application/json": '{"statusCode": 200}'})
        apigw.put_method_response(restApiId=api_id, resourceId=resource_id, httpMethod="ANY",
                                  statusCode="200")
        apigw.put_integration_response(restApiId=api_id, resourceId=resource_id,
                                       httpMethod="ANY", statusCode="200",
                                       responseTemplates={"application/json": '{"served": true}'})
    apigw.create_deployment(restApiId=api_id, stageName="live")
    stage_arn = f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}/stages/live"
    return ctx.api_url(api_id, "live"), stage_arn


def _delete_acl(wafv2, name: str, acl_id: str) -> None:
    """Delete the web ACL with a fresh lock token, waiting out a disassociation still settling."""
    for attempt in range(8):
        try:
            token = wafv2.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)["LockToken"]
            wafv2.delete_web_acl(Name=name, Scope=_SCOPE, Id=acl_id, LockToken=token)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code != "WAFAssociatedItemException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))


def _associate(wafv2, acl_arn: str, stage_arn: str) -> None:
    """AssociateWebACL, retried while the new stage is not yet known to WAF."""
    for attempt in range(10):
        try:
            wafv2.associate_web_acl(WebACLArn=acl_arn, ResourceArn=stage_arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "WAFUnavailableEntityException" or attempt == 9:
                raise
            time.sleep(min(2 * 2 ** attempt, 30))


def _metric_name(ctx, stem: str) -> str:
    return ctx.unique_name(stem).replace("-", "")


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/waf/latest/developerguide/waf-metrics.html
@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:metrics", "dp:endpoint",
      "plane:data", "timing:real-time")
def run(ctx) -> None:
    """Under WebACL=<ACL name>, AWS/WAFV2 counts blocks under Rule=ALL and Rule=<the rule's
    MetricName>, and default-action allows under Rule=<the ACL's MetricName>, never under
    Rule=Default_Action.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-metrics.html
    """
    wafv2 = ctx.client("wafv2")
    cw = ctx.client("cloudwatch")
    base, stage_arn = _mock_stage(ctx)

    acl_metric = _metric_name(ctx, "aclmetric")
    rule_metric = _metric_name(ctx, "denymetric")
    acl_name = ctx.unique_name("sim2real-wafmetric-acl-")
    summary = wafv2.create_web_acl(
        Name=acl_name, Scope=_SCOPE, DefaultAction={"Allow": {}},
        Rules=[{
            "Name": "deny", "Priority": 0,
            "Statement": {"ByteMatchStatement": {
                "SearchString": b"/deny", "FieldToMatch": {"UriPath": {}},
                "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
                "PositionalConstraint": "ENDS_WITH"}},
            "Action": {"Block": {}},
            "VisibilityConfig": {"SampledRequestsEnabled": False,
                                 "CloudWatchMetricsEnabled": True, "MetricName": rule_metric},
        }],
        VisibilityConfig={"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": True,
                          "MetricName": acl_metric},
        Tags=[{"Key": "sim2real", "Value": "cloudwatch__wafv2"}],
    )["Summary"]
    ctx.on_cleanup(lambda: _delete_acl(wafv2, acl_name, summary["Id"]))
    _associate(wafv2, summary["ARN"], stage_arn)
    ctx.on_cleanup(_teardown(lambda: wafv2.disassociate_web_acl(ResourceArn=stage_arn),
                             "WAFNonexistentItemException"))

    # A 200 on /deny was answered where the ACL is not yet in force, so WAF counted nothing for
    # it; every 403 is a block the metrics must carry.
    started = datetime.now(timezone.utc) - timedelta(minutes=2)
    deadline = time.monotonic() + _budget_s(ctx, _ENFORCE_WAIT_S)
    blocked, streak, pause = 0, 0, 2.0
    while streak < _STEADY_READS:
        status, body = _get(ctx, f"{base}/deny")
        blocked += status == 403
        streak, pause = (streak + 1, 2.0) if status == 403 else (0, min(pause * 2, 8.0))
        assert time.monotonic() < deadline, (
            f"/deny never answered 403 on {_STEADY_READS} reads in a row; last {status!r}")
        if streak < _STEADY_READS:
            time.sleep(pause)
    assert body == _BLOCK_BODY, f"the blocked /deny request answered body {body!r}"
    for i in range(_ALLOWED):
        status, _ = _get(ctx, f"{base}/ok?n={i}")
        assert status == 200, f"GET /ok (request {i + 1}) answered {status!r}, expected 200"

    def total(metric: str, webacl: str, rule: str) -> float | None:
        points = cw.get_metric_statistics(
            Namespace="AWS/WAFV2", MetricName=metric,
            Dimensions=[{"Name": "WebACL", "Value": webacl},
                        {"Name": "Rule", "Value": rule},
                        {"Name": "Region", "Value": ctx.region}],
            StartTime=started, EndTime=datetime.now(timezone.utc) + timedelta(minutes=2),
            Period=60, Statistics=["Sum"])["Datapoints"]
        return sum(p["Sum"] for p in points) if points else None

    def read() -> dict:
        return {
            "blocked_by_rule": total("BlockedRequests", acl_name, rule_metric),
            "allowed_by_acl_metric": total("AllowedRequests", acl_name, acl_metric),
            "blocked_rule_all": total("BlockedRequests", acl_name, "ALL"),
            "allowed_default_action": total("AllowedRequests", acl_name, "Default_Action"),
            "allowed_under_metric_as_webacl": total("AllowedRequests", acl_metric, acl_metric),
        }

    present = ("blocked_by_rule", "allowed_by_acl_metric", "blocked_rule_all")
    want = {"blocked_by_rule": float(blocked), "allowed_by_acl_metric": float(_ALLOWED),
            "blocked_rule_all": float(blocked), "allowed_default_action": None,
            "allowed_under_metric_as_webacl": None}
    deadline = time.monotonic() + _budget_s(ctx, _METRIC_WAIT_S)
    pause = 2.0
    while True:
        got = read()
        if all(got[k] is not None and got[k] >= want[k] for k in present):
            break
        assert time.monotonic() < deadline, (
            f"AWS/WAFV2 never reached {want!r} for {blocked} block(s) and {_ALLOWED} allow(s); "
            f"last read {got!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    assert got == want, f"AWS/WAFV2 sums settled at {got!r}, expected {want!r}"

    # The series a target might publish instead land in the same per-minute publication as the
    # three above, so further reads over a few periods confirm they stay absent.
    hold_until = time.monotonic() + _ABSENT_HOLD_S
    while time.monotonic() < hold_until:
        time.sleep(15.0)  # poll-interval: one-minute metric periods, read every 15 s
        again = read()
        assert again == want, f"AWS/WAFV2 sums moved to {again!r} after settling at {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
