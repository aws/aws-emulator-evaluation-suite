"""included-cookie-match-inspects-only-the-named-cookie-value-at-the-edge."""
from __future__ import annotations

import re
import secrets
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "included-cookie-match-inspects-only-the-named-cookie-value-at-the-edge"
GROUP = "rule-evaluation"
SERVICES = ["wafv2", "apigateway"]

SCOPE = "REGIONAL"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
COOKIE = "flavor"
VALUE = "forbidden"

# Cookie headers the rule must block: the included cookie carries the value.
MATCHED = [f"{COOKIE}={VALUE}", f"other=fine; {COOKIE}={VALUE}"]
# Cookie headers the rule must let through: the value sits only in a cookie the pattern leaves
# out, or only in a key, which MatchScope VALUE does not inspect.
UNMATCHED = [f"other={VALUE}", f"{VALUE}={COOKIE}", f"{COOKIE}=fine; other={VALUE}",
             f"{COOKIE}x={VALUE}", f"{COOKIE}={VALUE}s"]

# WAF reaches a new API Gateway stage only after it is visible to WAF (WAFUnavailableEntityException
# until then), and a rule reaches every edge node a little after association.
_ASSOCIATE_BUDGET_S = 300.0
_EDGE_BUDGET_S = 300.0


def _http_get(ctx, url, headers=None):
    """Status code of a GET at the edge; None when nothing answers."""
    try:
        return requests.get(url, headers=headers or {}, timeout=20, verify=ctx.http_verify).status_code
    except requests.RequestException:
        return None


def _until(fn, done, budget_s, what, pause_s=2.0):
    """Call ``fn`` until ``done(result)``; raise naming ``what`` and the last result on expiry."""
    deadline = time.monotonic() + budget_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last answer {result!r}")
        time.sleep(pause_s)


def _steady(ctx, url, headers, want, budget_s, what, runs=4):
    """Wait until ``runs`` successive GETs at the edge answer ``want``."""
    seen = []

    def probe():
        seen.append(_http_get(ctx, url, headers))
        tail = seen[-runs:]
        return len(tail) == runs and all(s == want for s in tail)

    try:
        _until(probe, bool, budget_s, what)
    except AssertionError:
        raise AssertionError(f"{what}: expected {runs} answers of {want} in a row, saw {seen[-12:]!r}")


def _delete_rest_api(ag, api_id):
    """DeleteRestApi is rate limited per account; back off a bounded number of times."""
    pause = 2.0
    for attempt in range(8):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 32.0)


def _delete_acl(w, name, acl_id):
    """Delete the web ACL with a fresh lock token; wait out a lingering association a bounded time."""
    pause = 2.0
    for attempt in range(8):
        try:
            token = w.get_web_acl(Name=name, Scope=SCOPE, Id=acl_id)["LockToken"]
            w.delete_web_acl(Name=name, Scope=SCOPE, Id=acl_id, LockToken=token)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code not in ("WAFAssociatedItemException", "WAFOptimisticLockException") or attempt == 7:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)


def _disassociate(w, resource_arn):
    try:
        w.disassociate_web_acl(ResourceArn=resource_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "WAFNonexistentItemException":
            raise


def _mock_stage(ctx, ag):
    """A REST API whose GET /hello answers 200 from a MOCK integration, deployed to a stage."""
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-ck-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _delete_rest_api(ag, api_id))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"REST API id has an unexpected form: {api_id!r}"
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res = ag.create_resource(restApiId=api_id, parentId=root, pathPart="hello")["id"]
    ag.put_method(restApiId=api_id, resourceId=res, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=res, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=res, httpMethod="GET",
                                statusCode="200", responseTemplates={"application/json": '{"ok": true}'})
    stage = "s" + secrets.token_hex(5)
    deployment = ag.create_deployment(restApiId=api_id)["id"]
    ag.create_stage(restApiId=api_id, stageName=stage, deploymentId=deployment)
    ctx.on_cleanup(lambda: ag.delete_stage(restApiId=api_id, stageName=stage))
    return api_id, stage


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:e2e", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A cookie match with IncludedCookies and MatchScope VALUE blocks only when the named cookie
    holds the value; the same value in another cookie or in a cookie's key passes.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_Cookies.html
    """
    w = ctx.client("wafv2")
    ag = ctx.client("apigateway")

    api_id, stage = _mock_stage(ctx, ag)
    url = ctx.rest_api_url(api_id, stage) + "/hello"
    _steady(ctx, url, {"Cookie": MATCHED[0]}, 200, _EDGE_BUDGET_S, "the stage serving before any web ACL")

    acl_name = ctx.unique_name("sim2real-ck-")
    metric = "ck" + secrets.token_hex(6)
    rule = {
        "Name": "block-cookie-value",
        "Priority": 0,
        "Statement": {"ByteMatchStatement": {
            "SearchString": VALUE.encode(),
            "FieldToMatch": {"Cookies": {"MatchPattern": {"IncludedCookies": [COOKIE]},
                                         "MatchScope": "VALUE", "OversizeHandling": "CONTINUE"}},
            "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
            "PositionalConstraint": "EXACTLY",
        }},
        "Action": {"Block": {}},
        "VisibilityConfig": {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                             "MetricName": metric + "r"},
    }
    summary = w.create_web_acl(
        Name=acl_name, Scope=SCOPE, DefaultAction={"Allow": {}}, Rules=[rule],
        VisibilityConfig={"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                          "MetricName": metric},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    ctx.on_cleanup(lambda: _delete_acl(w, acl_name, summary["Id"]))
    assert re.fullmatch(_UUID, summary["Id"]), f"web ACL Id is not a UUID: {summary['Id']!r}"
    acl_arn = f"arn:aws:wafv2:{ctx.region}:{ctx.account}:regional/webacl/{acl_name}/{summary['Id']}"
    assert summary["ARN"] == acl_arn, f"web ACL ARN is {summary['ARN']!r}, expected {acl_arn!r}"

    stored = w.get_web_acl(Name=acl_name, Scope=SCOPE, Id=summary["Id"])["WebACL"]["Rules"]
    cookies = stored[0]["Statement"]["ByteMatchStatement"]["FieldToMatch"]["Cookies"]
    assert cookies["MatchPattern"] == {"IncludedCookies": [COOKIE]}, (
        f"stored cookie match pattern is {cookies['MatchPattern']!r}"
    )

    stage_arn = f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}/stages/{stage}"

    def associate():
        try:
            w.associate_web_acl(WebACLArn=summary["ARN"], ResourceArn=stage_arn)
            return "associated"
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "WAFUnavailableEntityException":
                raise
            return exc.response["Error"]["Code"]

    _until(associate, lambda r: r == "associated", _ASSOCIATE_BUDGET_S,
           "AssociateWebACL accepting the new stage", pause_s=10.0)
    ctx.on_cleanup(lambda: _disassociate(w, stage_arn))

    linked = w.get_web_acl_for_resource(ResourceArn=stage_arn)["WebACL"]["Name"]
    assert linked == acl_name, f"GetWebACLForResource names {linked!r}, expected the check's own ACL"

    _steady(ctx, url, {"Cookie": MATCHED[0]}, 403, _EDGE_BUDGET_S,
            "the included cookie's value being blocked once the rule reaches the edge")

    # An edge node the rule has not reached yet answers 200, never 403: a matched case may take a
    # few requests to settle, while one 403 for an unmatched case is the rule matching it.
    for cookie in MATCHED:
        _steady(ctx, url, {"Cookie": cookie}, 403, 60.0, f"cookie header {cookie!r} being blocked", runs=2)

    let_through = {}
    for cookie in UNMATCHED:
        let_through[cookie] = [_http_get(ctx, url, {"Cookie": cookie}) for _ in range(3)]
    let_through["<no cookie>"] = [_http_get(ctx, url) for _ in range(3)]
    wrong = {c: got for c, got in let_through.items() if got != [200, 200, 200]}
    assert not wrong, f"cookie headers the pattern leaves out answered {wrong!r}, expected 200 each time"

    control = _http_get(ctx, url, {"Cookie": MATCHED[0]})
    assert control == 403, f"the included cookie answered {control!r} after the cases, expected 403"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
