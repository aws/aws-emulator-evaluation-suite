"""cookie-match-pattern-selects-cookies-by-exact-case-sensitive-key."""
from __future__ import annotations

import json
import random
import re
import string
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cookie-match-pattern-selects-cookies-by-exact-case-sensitive-key"
GROUP = "rule-evaluation"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"


def _word(n: int = 10) -> str:
    """Lowercase letters and digits only: stage and WAF metric names refuse other characters."""
    return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def _budget(ctx, cap_s: float, reserve_s: float = 90.0, floor_s: float = 30.0) -> float:
    """A wait bound: at most cap_s, never past the check's remaining time less reserve_s."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - reserve_s))


def _visibility(metric: str) -> dict:
    return {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
            "MetricName": metric}


def _code(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Code", "")


def _source_only_policy(ctx) -> str:
    """Invoke is allowed only from the runner's own egress ranges."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": "*", "Action": "execute-api:Invoke",
            "Resource": "execute-api:/*",
            "Condition": {"IpAddress": {"aws:SourceIp": ctx.ingress_cidrs()}},
        }],
    })


def _drop_rest_api(ctx, ag, api_id: str) -> None:
    """DeleteRestApi is rate limited per account; back off on TooManyRequests, raise otherwise."""
    pause = 2.0
    for _ in range(10):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            if _code(exc) == "NotFoundException":
                return
            left = ctx.time_left()
            if _code(exc) != "TooManyRequestsException" or (left is not None and left < pause + 2):
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError(f"REST API {api_id} still present after bounded delete attempts")


def _drop_web_acl(ctx, waf, name: str, acl_id: str) -> None:
    """Delete with a fresh lock token; the association can linger briefly after disassociation."""
    pause = 2.0
    for _ in range(10):
        try:
            token = waf.get_web_acl(Name=name, Scope=SCOPE, Id=acl_id)["LockToken"]
            waf.delete_web_acl(Name=name, Scope=SCOPE, Id=acl_id, LockToken=token)
            return
        except ClientError as exc:
            if _code(exc) == "WAFNonexistentItemException":
                return
            left = ctx.time_left()
            if _code(exc) not in ("WAFAssociatedItemException", "WAFOptimisticLockException") or (
                    left is not None and left < pause + 2):
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError(f"web ACL {name} still present after bounded delete attempts")


def _drop_association(waf, stage_arn: str) -> None:
    try:
        waf.disassociate_web_acl(ResourceArn=stage_arn)
    except ClientError as exc:
        if _code(exc) != "WAFNonexistentItemException":
            raise


def _attach(ctx, waf, acl_arn: str, stage_arn: str) -> None:
    """AssociateWebACL answers WAFUnavailableEntityException until WAF can see a new stage."""
    pause = 2.0
    for _ in range(12):
        try:
            waf.associate_web_acl(WebACLArn=acl_arn, ResourceArn=stage_arn)
            ctx.on_cleanup(lambda: _drop_association(waf, stage_arn))
            return
        except ClientError as exc:
            if _code(exc) != "WAFUnavailableEntityException":
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError("AssociateWebACL kept answering WAFUnavailableEntityException for the stage")


def _get(ctx, url: str, headers: dict):
    """One GET; a transport failure comes back as status None so a poll can keep going."""
    try:
        resp = requests.get(url, headers=headers, timeout=20, verify=ctx.http_verify,
                            allow_redirects=False)
    except requests.RequestException as exc:
        return None, {}, f"transport failure: {exc}"
    return resp.status_code, {k.lower(): v for k, v in resp.headers.items()}, resp.text


def _settled(ctx, url: str, headers: dict, want: int, *, cap_s: float, runs: int = 3):
    """Poll until `runs` consecutive answers carry status `want`; return the last answer."""
    deadline = time.monotonic() + _budget(ctx, cap_s)
    streak, seen, last = 0, [], None
    while True:
        last = _get(ctx, url, headers)
        seen.append(last[0])
        streak = streak + 1 if last[0] == want else 0
        if streak >= runs:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(
                f"GET {url} never answered {want} on {runs} consecutive requests; "
                f"recent statuses {seen[-10:]!r}, last body {last[2][:200]!r}")
        time.sleep(2.0)


def _cookie_rule(name: str, priority: int, suffix: str, pattern: dict) -> dict:
    """Block when the URI ends with suffix and a selected cookie's value is exactly 'bad'."""
    return {
        "Name": name, "Priority": priority, "Action": {"Block": {}},
        "VisibilityConfig": _visibility(name.replace("-", "")),
        "Statement": {"AndStatement": {"Statements": [
            {"ByteMatchStatement": {
                "SearchString": suffix.encode(), "FieldToMatch": {"UriPath": {}},
                "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
                "PositionalConstraint": "ENDS_WITH"}},
            {"ByteMatchStatement": {
                "SearchString": b"bad",
                "FieldToMatch": {"Cookies": {"MatchPattern": pattern, "MatchScope": "VALUE",
                                             "OversizeHandling": "CONTINUE"}},
                "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
                "PositionalConstraint": "EXACTLY"}},
        ]}},
    }


def _mock_get(ag, api_id: str, parent: str, part: str, text: str) -> None:
    res_id = ag.create_resource(restApiId=api_id, parentId=parent, pathPart=part)["id"]
    ag.put_method(restApiId=api_id, resourceId=res_id, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=res_id, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=res_id, httpMethod="GET",
                           statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=res_id, httpMethod="GET",
                                statusCode="200", responseTemplates={"application/json": text})


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """IncludedCookies [session] inspects only the cookie keyed exactly `session`, so Session=bad
    passes; ExcludedCookies [session] skips only that key, so Session=bad is blocked.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-fields-list.html
    """
    ag = ctx.client("apigateway")
    waf = ctx.client("wafv2")
    served = {"inc": "inc-" + _word(8), "exc": "exc-" + _word(8)}

    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-wafcookie-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        policy=_source_only_policy(ctx),
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _drop_rest_api(ctx, ag, api_id))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"CreateRestApi returned an id of form {api_id!r}"
    root = next(i["id"] for i in ag.get_resources(restApiId=api_id)["items"] if i["path"] == "/")
    for part, text in served.items():
        _mock_get(ag, api_id, root, part, text)
    stage = "s" + _word(8)
    ag.create_deployment(restApiId=api_id, stageName=stage)
    base = ctx.rest_api_url(api_id, stage)
    stage_arn = f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}/stages/{stage}"

    for part, text in served.items():
        before = _settled(ctx, f"{base}/{part}", {"Cookie": "session=bad"}, 200, cap_s=120.0,
                          runs=1)
        assert before[2] == text, (
            f"/{part} did not serve its MOCK body before WAF was attached: {before[2][:200]!r}")

    acl_name = "sim2realcookie" + _word(10)
    rules = [
        _cookie_rule("included-session", 0, "/inc", {"IncludedCookies": ["session"]}),
        _cookie_rule("excluded-session", 1, "/exc", {"ExcludedCookies": ["session"]}),
    ]
    acl = waf.create_web_acl(Name=acl_name, Scope=SCOPE, DefaultAction={"Allow": {}},
                             Rules=rules, VisibilityConfig=_visibility(acl_name),
                             Tags=[{"Key": "sim2real", "Value": CHECK}])["Summary"]
    ctx.on_cleanup(lambda: _drop_web_acl(ctx, waf, acl_name, acl["Id"]))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                        acl["Id"]), f"CreateWebACL returned an Id of unexpected form: {acl['Id']!r}"
    arn_form = (rf"arn:aws[a-z-]*:wafv2:{re.escape(ctx.region)}:{ctx.account}:regional/webacl/"
                rf"{acl_name}/{acl['Id']}")
    assert re.fullmatch(arn_form, acl["ARN"]), f"CreateWebACL returned an ARN of form {acl['ARN']!r}"
    _attach(ctx, waf, acl["ARN"], stage_arn)

    # Each blocked case is awaited first, so the served cases below are read after the rules apply.
    for part, cookie in (("inc", "session=bad"), ("exc", "Session=bad")):
        got = _settled(ctx, f"{base}/{part}", {"Cookie": cookie}, 403, cap_s=360.0)
        assert served[part] not in got[2], (
            f"/{part} with Cookie {cookie!r} was answered 403 but carried the origin body")

    for part, cookie in (("inc", "Session=bad"), ("inc", "session=good"), ("exc", "session=bad"),
                         ("inc", "other=bad")):
        got = _settled(ctx, f"{base}/{part}", {"Cookie": cookie}, 200, cap_s=60.0, runs=3)
        assert got[2] == served[part], (
            f"/{part} with Cookie {cookie!r} should reach the origin; got status {got[0]!r} "
            f"body {got[2][:200]!r}")

    both = _settled(ctx, f"{base}/exc", {"Cookie": "session=ok; Session=bad"}, 403, cap_s=60.0)
    assert served["exc"] not in both[2], f"/exc with both keys leaked the origin body: {both[2]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
