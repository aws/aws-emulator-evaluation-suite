"""xss-match-chains-url-decode-and-html-entity-decode-before-inspection."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "xss-match-chains-url-decode-and-html-entity-decode-before-inspection"
GROUP = "rule-evaluation"
SERVICES = ["apigateway", "wafv2"]

_SCOPE = "REGIONAL"
_HEADER = "x-sim2real-probe"
# URL-encoded HTML entities: only URL_DECODE followed by HTML_ENTITY_DECODE yields a script tag.
_LAYERED = "%26lt%3Bscript%26gt%3Balert(1)%26lt%3B%2Fscript%26gt%3B"
_PLAIN_SCRIPT = "<script>alert(1)</script>"
_BENIGN = "plain-greeting-value"
# WAF configuration reaches the stage's edge some seconds after the API call; ceilings only.
_SETTLE_S = 420.0
_RUN = 4
_API_DELETE_S = 300.0
_WAF_RETRY = frozenset({"WAFUnavailableEntityException", "WAFOptimisticLockException"})


def _vis(metric: str) -> dict:
    return {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False, "MetricName": metric}


def _xss_rule(transforms: list[str]) -> dict:
    return {
        "Name": "xssheader",
        "Priority": 0,
        "Statement": {"XssMatchStatement": {
            "FieldToMatch": {"SingleHeader": {"Name": _HEADER}},
            "TextTransformations": [{"Priority": i, "Type": t} for i, t in enumerate(transforms)],
        }},
        "Action": {"Block": {}},
        "VisibilityConfig": _vis("xssheader"),
    }


def _waf_call(fn, budget_s: float = 420.0):
    """fn(), retried only while WAF reports the entity not yet usable or the token raced."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    for _ in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _WAF_RETRY or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 60.0)
    return fn()


def _drop_api(ag, api_id: str) -> None:
    """DeleteRestApi, waiting out its per-account rate; not-found means gone."""
    deadline = time.monotonic() + _API_DELETE_S
    delay = 2.0
    for _ in range(10):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 40.0)
    raise AssertionError(f"REST API {api_id} was still throttled on delete after 10 attempts")


def _drop_acl(waf, name: str, acl_id: str) -> None:
    """DeleteWebACL with a fresh token, waiting out a lingering association; gone is fine."""
    def once():
        token = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)["LockToken"]
        waf.delete_web_acl(Name=name, Scope=_SCOPE, Id=acl_id, LockToken=token)

    deadline = time.monotonic() + 240.0
    delay = 2.0
    for _ in range(10):
        try:
            once()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code not in _WAF_RETRY | {"WAFAssociatedItemException"} or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    raise AssertionError(f"web ACL {name!r} was not deleted after 10 attempts")


def _status(ctx, url: str, value: str):
    try:
        return requests.get(url, headers={_HEADER: value}, timeout=20, verify=ctx.http_verify).status_code
    except requests.RequestException:
        return None


def _settle(ctx, url: str, value: str, want: int) -> list:
    """Poll until `want` is answered _RUN times in a row; returns the statuses seen."""
    seen: list = []
    streak = 0
    deadline = time.monotonic() + _SETTLE_S
    while streak < _RUN:
        code = _status(ctx, url, value)
        seen.append(code)
        streak = streak + 1 if code == want else 0
        if streak >= _RUN:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"header {value!r} never answered {want} {_RUN} times in a row; last {seen[-10:]!r}"
            )
        time.sleep(1.5)
    return seen


@tags(
    "axis:happy-path",
    "cap:c7",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """An XSS match statement applies several text transformations in sequence: a script tag hidden
    under URL encoding and HTML entities is blocked only while both URL_DECODE and HTML_ENTITY_DECODE run.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-xss-match.html
    """
    ag = ctx.client("apigateway")
    waf = ctx.client("wafv2")

    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-xssapi-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _drop_api(ag, api_id))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res = ag.create_resource(restApiId=api_id, parentId=root, pathPart="probe")["id"]
    ag.put_method(restApiId=api_id, resourceId=res, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=res, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=res, httpMethod="GET",
                                statusCode="200", selectionPattern="",
                                responseTemplates={"application/json": '{"served": true}'})
    deployment = ag.create_deployment(restApiId=api_id)["id"]
    ag.create_stage(restApiId=api_id, stageName="xss", deploymentId=deployment)
    ctx.on_cleanup(lambda: ag.delete_stage(restApiId=api_id, stageName="xss"))
    url = ctx.rest_api_url(api_id, "xss") + "/probe"
    _settle(ctx, url, _LAYERED, 200)

    name = ctx.unique_name("sim2real-xsvc-xssacl-")
    both = ["URL_DECODE", "HTML_ENTITY_DECODE"]
    acl = waf.create_web_acl(
        Name=name, Scope=_SCOPE, DefaultAction={"Allow": {}}, Rules=[_xss_rule(both)],
        VisibilityConfig=_vis("xssacl"), Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    acl_id = acl["Id"]
    ctx.on_cleanup(lambda: _drop_acl(waf, name, acl_id))
    stored = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)["WebACL"]["Rules"][0]
    got = [t["Type"] for t in stored["Statement"]["XssMatchStatement"]["TextTransformations"]]
    assert got == both, f"the XSS statement stored transformations {got!r}, expected {both!r}"

    stage_arn = f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}/stages/xss"
    _waf_call(lambda: waf.associate_web_acl(WebACLArn=acl["ARN"], ResourceArn=stage_arn))
    ctx.on_cleanup(lambda: waf.disassociate_web_acl(ResourceArn=stage_arn))

    _settle(ctx, url, _LAYERED, 403)
    assert _status(ctx, url, _BENIGN) == 200, "a benign header value was blocked by the XSS rule"

    def _set(transforms):
        def once():
            token = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)["LockToken"]
            waf.update_web_acl(Name=name, Scope=_SCOPE, Id=acl_id, DefaultAction={"Allow": {}},
                               Rules=[_xss_rule(transforms)], VisibilityConfig=_vis("xssacl"),
                               LockToken=token)
        _waf_call(once)

    _set(["URL_DECODE"])
    _settle(ctx, url, _PLAIN_SCRIPT, 403)
    _settle(ctx, url, _LAYERED, 200)

    _set(both)
    _settle(ctx, url, _LAYERED, 403)
    assert _status(ctx, url, _BENIGN) == 200, "a benign header value was blocked after the restore"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
