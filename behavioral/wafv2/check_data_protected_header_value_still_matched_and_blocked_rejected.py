"""data-protected-header-value-still-matched-and-blocked-rejected."""
from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-protected-header-value-still-matched-and-blocked-rejected"
GROUP = "data-protection"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
_STAGE = "probe"
_ACTIVE_WAIT_S = 300.0
_SAMPLE_WAIT_S = 600.0
_GUARDED = "x-member-ref"
_TAG = "x-probe-tag"
_GATE = "x-gate"
_DENIED = "member-denied-5519"
_ALLOWED = "member-denied-5510"


def _wait_s(ctx, cap_s: float) -> float:
    """cap_s, kept inside the time the runner has left."""
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 90.0))


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _status(ctx, url: str, headers: dict) -> int | None:
    """The HTTP status of a GET, or None while the stage does not answer yet."""
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=20, context=_ssl_context(ctx.http_verify)) as r:
            return r.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except OSError:
        return None


def _mock_stage(ctx) -> tuple[str, str]:
    """A REST API whose root GET answers 200 from a mock integration, deployed to one stage."""
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-protblock-api-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    apigw.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    apigw.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET",
                              statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=root, httpMethod="GET",
                                   statusCode="200", responseTemplates={"application/json": "{}"})
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    stage_arn = f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}/stages/{_STAGE}"
    return ctx.api_url(api_id, _STAGE), stage_arn


def _header_rule(name: str, priority: int, header: str, value: str, how: str,
                 action: dict) -> dict:
    return {
        "Name": name, "Priority": priority, "Action": action,
        "Statement": {"ByteMatchStatement": {
            "FieldToMatch": {"SingleHeader": {"Name": header}},
            "SearchString": value.encode(), "PositionalConstraint": how,
            "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
        }},
        "VisibilityConfig": {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": False,
                             "MetricName": name},
    }


def _drop_acl(waf, name: str, acl_id: str) -> None:
    try:
        token = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)["LockToken"]
        waf.delete_web_acl(Name=name, Scope=_SCOPE, Id=acl_id, LockToken=token)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "WAFNonexistentItemException":
            raise


def _attach(waf, acl_arn: str, stage_arn: str) -> None:
    """Associate, retrying while a freshly deployed stage is not yet visible to WAF."""
    pause = 2.0
    for attempt in range(10):
        try:
            waf.associate_web_acl(WebACLArn=acl_arn, ResourceArn=stage_arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "WAFUnavailableEntityException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A rule matching a header that data protection substitutes still sees the raw value: that
    value is blocked with 403 while its neighbour passes, and the BLOCK sample shows REDACTED.
    """
    waf = ctx.client("wafv2")
    base, stage_arn = _mock_stage(ctx)
    marker = ctx.unique_name("probe-")
    protection = {"DataProtections": [{
        "Field": {"FieldType": "SINGLE_HEADER", "FieldKeys": [_GUARDED]},
        "Action": "SUBSTITUTION",
    }]}
    acl_name = ctx.unique_name("sim2real-protblock-")
    acl = waf.create_web_acl(
        Name=acl_name, Scope=_SCOPE, DefaultAction={"Allow": {}},
        Rules=[_header_rule("gate", 0, _GATE, "closed", "EXACTLY", {"Block": {}}),
               _header_rule("deny", 1, _GUARDED, _DENIED, "EXACTLY", {"Block": {}})],
        DataProtectionConfig=protection,
        VisibilityConfig={"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": False,
                          "MetricName": "protblock"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    ctx.on_cleanup(lambda aid=acl["Id"]: _drop_acl(waf, acl_name, aid))
    _attach(waf, acl["ARN"], stage_arn)
    ctx.on_cleanup(_teardown(lambda: waf.disassociate_web_acl(ResourceArn=stage_arn),
                             "WAFNonexistentItemException"))

    # The association takes effect asynchronously; wait until the gate rule blocks.
    deadline = time.monotonic() + _wait_s(ctx, _ACTIVE_WAIT_S)
    streak, last = 0, None
    while streak < 3:
        last = _status(ctx, base, {_GATE: "closed"})
        streak = streak + 1 if last == 403 else 0
        if streak < 3:
            assert time.monotonic() < deadline, (
                f"the gate rule never blocked through the stage; last status {last!r}")
            time.sleep(2)

    start = datetime.now(timezone.utc) - timedelta(minutes=2)
    allowed = _status(ctx, base, {_GUARDED: _ALLOWED, _TAG: f"{marker}-pass"})
    assert allowed == 200, f"the neighbouring header value answered {allowed!r}, expected 200"
    denied_tag = f"{marker}-deny"
    denied = _status(ctx, base, {_GUARDED: _DENIED, _TAG: denied_tag})
    assert denied == 403, f"the protected header's blocked value answered {denied!r}, expected 403"

    def sample() -> dict | None:
        page = waf.get_sampled_requests(
            WebAclArn=acl["ARN"], RuleMetricName="deny", Scope=_SCOPE, MaxItems=100,
            TimeWindow={"StartTime": start,
                        "EndTime": datetime.now(timezone.utc) + timedelta(minutes=1)})
        for s in page.get("SampledRequests", []):
            hdrs = {h["Name"].lower(): h["Value"] for h in s["Request"]["Headers"]}
            if hdrs.get(_TAG) == denied_tag:
                return {"action": s.get("Action"), "headers": hdrs}
        return None

    deadline = time.monotonic() + _wait_s(ctx, _SAMPLE_WAIT_S)
    seen, pause = sample(), 2.0
    while seen is None:
        assert time.monotonic() < deadline, (
            "GetSampledRequests for rule 'deny' never sampled the blocked request")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
        seen = sample()
    assert seen["action"] == "BLOCK", f"the denied request was sampled as {seen['action']!r}"
    assert seen["headers"].get(_GUARDED) == "REDACTED", (
        f"the protected header read {seen['headers'].get(_GUARDED)!r} in the sample, "
        "expected 'REDACTED'")
    leaked = sorted(n for n, v in seen["headers"].items() if _DENIED in v)
    assert not leaked, f"the blocked value still appears under header(s) {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
