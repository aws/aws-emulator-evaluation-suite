"""web-acl-with-its-own-metrics-disabled-publishes-no-default-action-series."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "web-acl-with-its-own-metrics-disabled-publishes-no-default-action-series"
GROUP = "metric-suppression"
SERVICES = ["cloudwatch", "wafv2"]

_SCOPE = "REGIONAL"
_ENFORCE_WAIT_S = 240.0
_METRIC_WAIT_S = 900.0
_ABSENT_HOLD_S = 90.0
_STEADY_READS = 3
_ALLOWED = 3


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


def _get(ctx, url: str) -> int:
    """The status of a GET; an unreachable stage raises."""
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=20, context=_tls(ctx.http_verify)) as resp:
            resp.read()
            return resp.status
    except urllib.error.HTTPError as exc:
        return exc.code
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


def _mock_api(ctx, stages: tuple[str, ...]) -> str:
    """A REST API served by a MOCK integration on each of ``stages``, invocable only from the
    runner's CIDRs."""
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
        name=ctx.unique_name("sim2real-wafquiet-"),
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
    for stage in stages:
        apigw.create_deployment(restApiId=api_id, stageName=stage)
    return api_id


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


def _until_blocking(ctx, url: str, timeout_s: float) -> int:
    """Poll url until it answers 403 on _STEADY_READS consecutive reads; the 403s it saw.

    A 200 was answered where the ACL is not yet in force, so WAF counted nothing for it.
    """
    deadline = time.monotonic() + timeout_s
    streak, pause, status, blocked = 0, 2.0, None, 0
    while streak < _STEADY_READS:
        status = _get(ctx, url)
        blocked += status == 403
        streak, pause = (streak + 1, 2.0) if status == 403 else (0, min(pause * 2, 8.0))
        assert time.monotonic() < deadline, (
            f"{url} never answered 403 on {_STEADY_READS} reads in a row; last {status!r}")
        if streak < _STEADY_READS:
            time.sleep(pause)
    return blocked


def _metric_name(ctx, stem: str) -> str:
    return ctx.unique_name(stem).replace("-", "")


def _acl(ctx, wafv2, metric: str, acl_metrics: bool) -> tuple[str, dict]:
    """A web ACL whose one rule blocks /deny; ``acl_metrics`` sets only the ACL's own metrics."""
    name = ctx.unique_name("sim2real-wafquiet-acl-")
    summary = wafv2.create_web_acl(
        Name=name, Scope=_SCOPE, DefaultAction={"Allow": {}},
        Rules=[{
            "Name": "deny", "Priority": 0,
            "Statement": {"ByteMatchStatement": {
                "SearchString": b"/deny", "FieldToMatch": {"UriPath": {}},
                "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
                "PositionalConstraint": "ENDS_WITH"}},
            "Action": {"Block": {}},
            "VisibilityConfig": {"SampledRequestsEnabled": False,
                                 "CloudWatchMetricsEnabled": True,
                                 "MetricName": metric + "deny"},
        }],
        VisibilityConfig={"SampledRequestsEnabled": False,
                          "CloudWatchMetricsEnabled": acl_metrics, "MetricName": metric},
        Tags=[{"Key": "sim2real", "Value": "cloudwatch__wafv2"}],
    )["Summary"]
    ctx.on_cleanup(lambda: _delete_acl(wafv2, name, summary["Id"]))
    return name, summary


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/waf/latest/developerguide/waf-metrics.html
@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:metrics",
      "dp:endpoint", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """With CloudWatchMetricsEnabled false on the web ACL itself, its default-action allows publish
    no AllowedRequests series under Rule=<its MetricName> or Rule=Default_Action though its rule's
    blocks still do; a twin ACL with metrics on publishes its allows.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_VisibilityConfig.html
    """
    wafv2 = ctx.client("wafv2")
    cw = ctx.client("cloudwatch")
    api_id = _mock_api(ctx, ("loud", "quiet"))

    metrics = {"loud": _metric_name(ctx, "loudacl"), "quiet": _metric_name(ctx, "quietacl")}
    names = {}
    for stage, enabled in (("loud", True), ("quiet", False)):
        names[stage], summary = _acl(ctx, wafv2, metrics[stage], enabled)
        stage_arn = f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}/stages/{stage}"
        _associate(wafv2, summary["ARN"], stage_arn)
        ctx.on_cleanup(_teardown(
            lambda arn=stage_arn: wafv2.disassociate_web_acl(ResourceArn=arn),
            "WAFNonexistentItemException"))

    started = datetime.now(timezone.utc) - timedelta(minutes=2)
    blocked = {
        stage: _until_blocking(ctx, f"{ctx.api_url(api_id, stage)}/deny",
                               _budget_s(ctx, _ENFORCE_WAIT_S))
        for stage in ("loud", "quiet")
    }
    for i in range(_ALLOWED):
        for stage in ("loud", "quiet"):
            status = _get(ctx, f"{ctx.api_url(api_id, stage)}/ok?n={i}")
            assert status == 200, f"GET /ok on stage {stage} answered {status!r}, expected 200"

    def total(metric: str, stage: str, rule: str) -> float | None:
        points = cw.get_metric_statistics(
            Namespace="AWS/WAFV2", MetricName=metric,
            Dimensions=[{"Name": "WebACL", "Value": names[stage]},
                        {"Name": "Rule", "Value": rule},
                        {"Name": "Region", "Value": ctx.region}],
            StartTime=started, EndTime=datetime.now(timezone.utc) + timedelta(minutes=2),
            Period=60, Statistics=["Sum"])["Datapoints"]
        return sum(p["Sum"] for p in points) if points else None

    def read() -> dict:
        return {
            "loud_allowed": total("AllowedRequests", "loud", metrics["loud"]),
            "quiet_blocked_by_rule": total("BlockedRequests", "quiet", metrics["quiet"] + "deny"),
            "quiet_allowed_by_acl_metric": total("AllowedRequests", "quiet", metrics["quiet"]),
            "quiet_allowed_default_action": total("AllowedRequests", "quiet", "Default_Action"),
        }

    want = {"loud_allowed": float(_ALLOWED), "quiet_blocked_by_rule": float(blocked["quiet"]),
            "quiet_allowed_by_acl_metric": None, "quiet_allowed_default_action": None}
    deadline = time.monotonic() + _budget_s(ctx, _METRIC_WAIT_S)
    pause = 2.0
    while True:
        got = read()
        assert (got["quiet_allowed_by_acl_metric"], got["quiet_allowed_default_action"]) == (
            None, None), (
            f"the ACL with its own metrics disabled published AllowedRequests: {got!r}")
        if all(got[k] is not None and got[k] >= want[k]
               for k in ("loud_allowed", "quiet_blocked_by_rule")):
            break
        assert time.monotonic() < deadline, (
            f"AWS/WAFV2 never reached {want!r}; last read {got!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    assert got == want, f"AWS/WAFV2 sums settled at {got!r}, expected {want!r}"

    # The quiet ACL's rule series and the twin's allows land in the same per-minute publication
    # its allows would, so further reads confirm both allow series stay absent.
    hold_until = time.monotonic() + _ABSENT_HOLD_S
    while time.monotonic() < hold_until:
        time.sleep(15.0)  # poll-interval: one-minute metric periods, read every 15 s
        again = read()
        assert again == want, f"AWS/WAFV2 sums moved to {again!r} after settling at {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
