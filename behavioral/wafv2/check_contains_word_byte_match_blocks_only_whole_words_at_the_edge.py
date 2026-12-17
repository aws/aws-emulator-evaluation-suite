"""contains-word-byte-match-blocks-only-whole-words-at-the-edge."""
from __future__ import annotations

import re
import secrets
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "contains-word-byte-match-blocks-only-whole-words-at-the-edge"
GROUP = "rule-evaluation"
SERVICES = ["wafv2", "apigateway"]

SCOPE = "REGIONAL"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
HEADER = "x-agent-tag"
WORD = "crawlerx"

# Header values the rule must block: the word stands alone or is bounded by a non-word character.
WHOLE_WORD = [WORD, f";{WORD}", f"{WORD};", f"-{WORD};", f"agent {WORD} v2", f"{WORD}-tail", f"{WORD}."]
# Header values the rule must let through: the word is glued to a letter, digit or underscore.
GLUED = [f"x{WORD}", f"{WORD}s", f"{WORD}_2", f"{WORD}9", f"pre{WORD}post"]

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
        name=ctx.unique_name("sim2real-cw-"),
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
    """A CONTAINS_WORD byte match blocks a header holding the word alone or between non-word
    characters, and lets the same letters through when a letter, digit or underscore touches them.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_ByteMatchStatement.html
    """
    w = ctx.client("wafv2")
    ag = ctx.client("apigateway")

    api_id, stage = _mock_stage(ctx, ag)
    url = ctx.rest_api_url(api_id, stage) + "/hello"
    _steady(ctx, url, {HEADER: WORD}, 200, _EDGE_BUDGET_S, "the stage serving before any web ACL")

    acl_name = ctx.unique_name("sim2real-cw-")
    metric = "cw" + secrets.token_hex(6)
    rule = {
        "Name": "block-word",
        "Priority": 0,
        "Statement": {"ByteMatchStatement": {
            "SearchString": WORD.encode(),
            "FieldToMatch": {"SingleHeader": {"Name": HEADER}},
            "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
            "PositionalConstraint": "CONTAINS_WORD",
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
    got = stored[0]["Statement"]["ByteMatchStatement"]["PositionalConstraint"]
    assert got == "CONTAINS_WORD", f"stored rule has positional constraint {got!r}, not CONTAINS_WORD"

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

    _steady(ctx, url, {HEADER: WORD}, 403, _EDGE_BUDGET_S,
            "the bare word being blocked once the rule reaches the edge")

    # An edge node the rule has not reached yet answers 200, never 403: a blocked case may take a
    # few requests to settle, while one 403 for a glued case is the rule matching it.
    for value in WHOLE_WORD:
        _steady(ctx, url, {HEADER: value}, 403, 60.0, f"header value {value!r} being blocked", runs=2)

    let_through = {}
    for value in GLUED:
        let_through[value] = [_http_get(ctx, url, {HEADER: value}) for _ in range(3)]
    let_through["<no header>"] = [_http_get(ctx, url) for _ in range(3)]
    wrong = {v: got for v, got in let_through.items() if got != [200, 200, 200]}
    assert not wrong, f"values that are not whole words answered {wrong!r}, expected 200 each time"

    control = _http_get(ctx, url, {HEADER: WORD})
    assert control == 403, f"the bare word answered {control!r} after the cases, expected 403"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
