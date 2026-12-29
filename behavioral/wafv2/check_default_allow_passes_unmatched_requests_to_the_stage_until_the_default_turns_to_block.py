"""default-allow-passes-unmatched-requests-to-the-stage-until-the-default-turns-to-block."""
from __future__ import annotations

import re
import secrets
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "default-allow-passes-unmatched-requests-to-the-stage-until-the-default-turns-to-block"
GROUP = "rule-evaluation"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
STAGE = "edge"
GATE_HEADER = "x-sim2real-gate"
_WAF_GONE = "WAFNonexistentItemException"


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _get(url: str, verify, headers: dict | None = None) -> tuple[int | None, str]:
    """(status, body) of one GET; status is None when no HTTP answer came back."""
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=20, context=_ssl_context(verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError):
        return None, ""


def _until(ctx, what: str, probe, cap_s: float):
    """Poll ``probe`` (read first, backoff from 2 s) until it returns a truthy value."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(cap_s, left - 120.0))
    pause = 2.0
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _retrying(fn, code: str, attempts: int = 8):
    """Call ``fn``, retrying only ``code`` with backoff, at most ``attempts`` times."""
    pause = 2.0
    for n in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or n == attempts - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError("unreachable")


def _gate_rule() -> dict:
    return {
        "Name": "gate-closed",
        "Priority": 0,
        "Action": {"Block": {}},
        "Statement": {"ByteMatchStatement": {
            "SearchString": b"closed",
            "FieldToMatch": {"SingleHeader": {"Name": GATE_HEADER}},
            "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
            "PositionalConstraint": "EXACTLY",
        }},
        "VisibilityConfig": {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                             "MetricName": "gateclosed"},
    }


def _drop_acl(waf, name: str, acl_id: str):
    def undo() -> None:
        def once() -> None:
            token = waf.get_web_acl(Name=name, Scope=SCOPE, Id=acl_id)["LockToken"]
            waf.delete_web_acl(Name=name, Scope=SCOPE, Id=acl_id, LockToken=token)
        try:
            _retrying(once, "WAFAssociatedItemException")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _WAF_GONE:
                raise
    return undo


def _drop_api(apigw, api_id: str):
    def undo() -> None:
        try:
            _retrying(lambda: apigw.delete_rest_api(restApiId=api_id), "TooManyRequestsException")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
    return undo


def _detach(waf, stage_arn: str):
    def undo() -> None:
        try:
            waf.disassociate_web_acl(ResourceArn=stage_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _WAF_GONE:
                raise
    return undo


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """With DefaultAction Allow, a request no rule matches reaches the protected stage's integration
    while a matching rule still blocks; turning the default to Block refuses the same request.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_DefaultAction.html
    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-default-action.html
    """
    waf = ctx.client("wafv2")
    apigw = ctx.client("apigateway")
    name = ctx.unique_name("sim2real-dflt-")
    marker = f"reached-{secrets.token_hex(8)}"
    visibility = {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                  "MetricName": "dfltallow"}

    acl = waf.create_web_acl(
        Name=name, Scope=SCOPE, DefaultAction={"Allow": {}}, Rules=[_gate_rule()],
        VisibilityConfig=visibility, Tags=[{"Key": "sim2real", "Value": CHECK}])["Summary"]
    ctx.on_cleanup(_drop_acl(waf, name, acl["Id"]))
    assert re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", acl["Id"]), (
        f"CreateWebACL returned an Id of unexpected form: {acl['Id']!r}")
    assert re.fullmatch(
        rf"arn:[^:]+:wafv2:{re.escape(ctx.region)}:{ctx.account}:regional/webacl/"
        rf"{re.escape(name)}/{re.escape(acl['Id'])}", acl["ARN"]), (
        f"CreateWebACL returned an ARN of unexpected form for {name!r}")

    api_id = apigw.create_rest_api(
        name=name, endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_drop_api(apigw, api_id))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"CreateRestApi id of unexpected form: {api_id!r}"
    root = apigw.get_resources(restApiId=api_id)["items"][0]["id"]
    apigw.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    apigw.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET",
                              statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=root, httpMethod="GET",
                                   statusCode="200",
                                   responseTemplates={"application/json": marker})
    apigw.create_deployment(restApiId=api_id, stageName=STAGE)
    stage_arn = f"arn:{acl['ARN'].split(':')[1]}:apigateway:{ctx.region}::/restapis/{api_id}/stages/{STAGE}"

    # A new stage is refused as unavailable until WAF can see it.
    _retrying(lambda: waf.associate_web_acl(WebACLArn=acl["ARN"], ResourceArn=stage_arn),
              "WAFUnavailableEntityException", attempts=10)
    ctx.on_cleanup(_detach(waf, stage_arn))
    bound = waf.get_web_acl_for_resource(ResourceArn=stage_arn)["WebACL"]
    assert bound["Id"] == acl["Id"], "GetWebACLForResource names a different web ACL"

    url = ctx.api_url(api_id, STAGE) + "/"
    verify = ctx.http_verify
    closed = {GATE_HEADER: "closed"}
    _until(ctx, "the stage to serve its integration", lambda: _get(url, verify)[0] == 200, 300.0)
    _until(ctx, "the gate rule to block at the stage",
           lambda: _get(url, verify, closed)[0] == 403, 420.0)

    plain = _get(url, verify)
    assert plain == (200, marker), f"an unmatched GET under default Allow answered {plain!r}"
    near = _get(url, verify, {GATE_HEADER: "closed-not"})
    assert near == (200, marker), f"a near-miss gate value under default Allow answered {near!r}"

    current = waf.get_web_acl(Name=name, Scope=SCOPE, Id=acl["Id"])
    waf.update_web_acl(Name=name, Scope=SCOPE, Id=acl["Id"], LockToken=current["LockToken"],
                       DefaultAction={"Block": {}}, Rules=[_gate_rule()],
                       VisibilityConfig=visibility)
    stored = waf.get_web_acl(Name=name, Scope=SCOPE, Id=acl["Id"])["WebACL"]["DefaultAction"]
    assert stored == {"Block": {}}, f"DefaultAction read back as {stored!r}"

    def _both_refused():
        pair = (_get(url, verify), _get(url, verify, {GATE_HEADER: "closed-not"}))
        return pair if all(r[0] == 403 for r in pair) else None

    refused = _until(ctx, "the Block default to refuse unmatched GETs", _both_refused, 420.0)
    assert all(marker not in body for _, body in refused), (
        f"a request refused by the Block default still carried the integration's body: {refused!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
