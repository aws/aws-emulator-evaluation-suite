"""data-protection-substitutes-a-protected-header-in-sampled-requests."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-protection-substitutes-a-protected-header-in-sampled-requests"
GROUP = "data-protection"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
_ENFORCE_WAIT_S = 240.0
_SAMPLE_WAIT_S = 600.0
_STEADY_READS = 5
_SENT = 4
_PROTECTED = "x-secret"
_PROTECTED_VALUE = "hunter2"
_VISIBLE = "x-trace-tag"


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


def _get(ctx, url: str, headers: dict | None = None) -> int:
    """The status of a GET; an unreachable stage raises."""
    req = urllib.request.Request(url, method="GET", headers=headers or {})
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
        name=ctx.unique_name("sim2real-dataprot-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        policy=json.dumps(policy),
        tags={"sim2real": "wafv2"},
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


def _until_steady(ctx, url: str, want: int, timeout_s: float) -> None:
    """Poll url until it answers want on _STEADY_READS consecutive reads."""
    deadline = time.monotonic() + timeout_s
    streak, last, pause = 0, None, 2.0
    while True:
        last = _get(ctx, url)
        if last == want:
            streak, pause = streak + 1, 2.0
        else:
            streak, pause = 0, min(pause * 2, 8.0)
        if streak >= _STEADY_READS:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{url} never answered {want} on {_STEADY_READS} reads in a row within "
                f"{timeout_s:.0f}s; last status {last!r}")
        time.sleep(pause)


def _rule(name: str, priority: int, path: str, action: dict) -> dict:
    return {
        "Name": name, "Priority": priority,
        "Statement": {"ByteMatchStatement": {
            "SearchString": path.encode(), "FieldToMatch": {"UriPath": {}},
            "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
            "PositionalConstraint": "ENDS_WITH"}},
        "Action": action,
        "VisibilityConfig": {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": False,
                             "MetricName": name},
    }


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A web ACL's SUBSTITUTION data protection on one header replaces that header's value with
    REDACTED in GetSampledRequests, while every other header of the same request stays verbatim.
    """
    wafv2 = ctx.client("wafv2")
    base, stage_arn = _mock_stage(ctx)

    protection = {"DataProtections": [{
        "Field": {"FieldType": "SINGLE_HEADER", "FieldKeys": [_PROTECTED]},
        "Action": "SUBSTITUTION",
        "ExcludeRuleMatchDetails": False,
        "ExcludeRateBasedDetails": False,
    }]}
    acl_name = ctx.unique_name("sim2real-dataprot-acl-")
    summary = wafv2.create_web_acl(
        Name=acl_name, Scope=_SCOPE, DefaultAction={"Allow": {}},
        Rules=[_rule("gate", 0, "/gate", {"Block": {}}),
               _rule("audit", 1, "/audit", {"Count": {}})],
        DataProtectionConfig=protection,
        VisibilityConfig={"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": False,
                          "MetricName": "dataprotacl"},
        Tags=[{"Key": "sim2real", "Value": "wafv2"}],
    )["Summary"]
    ctx.on_cleanup(lambda: _delete_acl(wafv2, acl_name, summary["Id"]))

    stored = wafv2.get_web_acl(Name=acl_name, Scope=_SCOPE, Id=summary["Id"])["WebACL"]
    assert stored.get("DataProtectionConfig") == protection, (
        f"GetWebACL returned DataProtectionConfig {stored.get('DataProtectionConfig')!r}")

    _associate(wafv2, summary["ARN"], stage_arn)
    ctx.on_cleanup(_teardown(lambda: wafv2.disassociate_web_acl(ResourceArn=stage_arn),
                             "WAFNonexistentItemException"))
    _until_steady(ctx, f"{base}/gate", 403, _budget_s(ctx, _ENFORCE_WAIT_S))

    marker = ctx.unique_name("trace-")
    start = datetime.now(timezone.utc) - timedelta(minutes=2)
    for i in range(_SENT):
        status = _get(ctx, f"{base}/audit",
                      headers={_PROTECTED: _PROTECTED_VALUE, _VISIBLE: marker})
        assert status == 200, f"counted request {i + 1} answered {status!r}, expected 200"

    def ours() -> list[dict]:
        page = wafv2.get_sampled_requests(
            WebAclArn=summary["ARN"], RuleMetricName="audit", Scope=_SCOPE,
            TimeWindow={"StartTime": start,
                        "EndTime": datetime.now(timezone.utc) + timedelta(minutes=1)},
            MaxItems=100)
        found = []
        for sample in page.get("SampledRequests", []):
            values = {h["Name"].lower(): h["Value"] for h in sample["Request"]["Headers"]}
            if values.get(_VISIBLE) == marker:
                found.append(sample)
        return found

    deadline = time.monotonic() + _budget_s(ctx, _SAMPLE_WAIT_S)
    samples, pause = ours(), 2.0
    while not samples:
        assert time.monotonic() < deadline, (
            f"GetSampledRequests for rule 'audit' returned no sample carrying {_VISIBLE} of this "
            f"run after {_SENT} counted requests")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
        samples = ours()

    for sample in samples:
        assert sample["Action"] == "COUNT", f"a sampled request reported action {sample['Action']!r}"
        headers = {h["Name"].lower(): h["Value"] for h in sample["Request"]["Headers"]}
        assert headers.get(_PROTECTED) == "REDACTED", (
            f"the protected header read {headers.get(_PROTECTED)!r} in the sample, expected "
            f"'REDACTED'")
        assert headers.get(_VISIBLE) == marker, (
            f"the unprotected header read {headers.get(_VISIBLE)!r}, expected it verbatim")
        leaked = sorted(n for n, v in headers.items() if _PROTECTED_VALUE in v)
        assert not leaked, f"the protected value still appears under header(s) {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
