"""sqli-match-on-one-query-argument-blocks-injection-only-in-that-argument."""
from __future__ import annotations

import re
import secrets
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqli-match-on-one-query-argument-blocks-injection-only-in-that-argument"
GROUP = "rule-evaluation"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
REST_API_ID = re.compile(r"[a-z0-9]{10}")
GONE = "WAFNonexistentItemException"
# The body API Gateway serves for a request its web ACL blocks.
BLOCKED = '{"message":"Forbidden"}'
# Write calls WAF answers while a fresh entity or an association is still settling.
SETTLING = ("WAFUnavailableEntityException", "WAFAssociatedItemException",
            "WAFOptimisticLockException", "ThrottlingException")


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _get(ctx, url: str, query: dict):
    """(status, body) of one GET with ``query`` encoded; status None when nothing answered."""
    full = url + "?" + urllib.parse.urlencode(query)
    try:
        with urllib.request.urlopen(full, timeout=20, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except OSError as exc:
        return None, f"no answer: {exc}"


def _settle(ctx, url: str, query: dict, want: int, what: str, runs: int = 4):
    """Poll until ``runs`` successive answers for ``query`` are ``want``; the edge updates unevenly."""
    left = ctx.time_left()
    deadline = time.monotonic() + (360.0 if left is None else max(30.0, min(360.0, left - 120)))
    streak, seen = 0, []
    while True:
        status, body = _get(ctx, url, query)
        seen.append(status)
        streak = streak + 1 if status == want else 0
        if streak >= runs:
            return body
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: never {want} on {runs} successive requests; "
                                 f"last statuses {seen[-10:]!r}")
        time.sleep(2.0)


def _until_settled(ctx, call, budget_s: float = 300.0):
    """Repeat ``call`` while WAF answers a settling code, up to ``budget_s`` and 10 attempts."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in SETTLING or time.monotonic() > deadline \
                    or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 45.0)
    raise AssertionError("retry loop exited without a result")


def _undo(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_rest_api(apigw, api_id: str) -> None:
    """DeleteRestApi is rate limited per account; back off on TooManyRequests, bounded."""
    pause = 2.0
    for attempt in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


def _mock_stage(ctx, apigw, marker: str) -> tuple[str, str]:
    """A REGIONAL REST API whose GET /orders answers 200 from a MOCK integration; (api id, stage)."""
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-sqli-edge-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _drop_rest_api(apigw, api_id))
    assert REST_API_ID.fullmatch(api_id), f"CreateRestApi returned an id of length {len(api_id)}"
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="orders")["id"]
    apigw.put_method(restApiId=api_id, resourceId=res, httpMethod="GET", authorizationType="NONE")
    apigw.put_integration(restApiId=api_id, resourceId=res, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(
        restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": '{"served": "%s"}' % marker})
    stage = "edge" + secrets.token_hex(4)
    apigw.create_deployment(restApiId=api_id, stageName=stage)
    return api_id, stage


def _visibility(name: str) -> dict:
    return {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
            "MetricName": name}


INJECTION = "1' OR '1'='1"


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A SqliMatchStatement on the URL-decoded query argument "id" blocks a tautology injected there,
    admits a plain id, and leaves the same injection in any other argument uninspected.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-sqli-match.html
    """
    waf = ctx.client("wafv2")
    apigw = ctx.client("apigateway")
    marker = secrets.token_hex(6)

    api_id, stage = _mock_stage(ctx, apigw, marker)
    url = ctx.rest_api_url(api_id, stage) + "/orders"
    body = _settle(ctx, url, {"id": INJECTION}, 200, "the stage before any web ACL")
    assert marker in body, f"the stage did not serve its own integration: {body[:200]!r}"

    acl_name = ctx.unique_name("sim2real-sqli-acl-")
    metric = acl_name.replace("-", "")[:128]
    rule = {"Name": "sqli", "Priority": 0, "Action": {"Block": {}},
            "VisibilityConfig": _visibility("sqli"),
            "Statement": {"SqliMatchStatement": {
                "FieldToMatch": {"SingleQueryArgument": {"Name": "id"}},
                "TextTransformations": [{"Priority": 0, "Type": "URL_DECODE"}]}}}
    acl = _until_settled(ctx, lambda: waf.create_web_acl(
        Name=acl_name, Scope=SCOPE, DefaultAction={"Allow": {}}, Rules=[rule],
        VisibilityConfig=_visibility(metric), Tags=[{"Key": "sim2real", "Value": CHECK}],
    ))["Summary"]

    def _drop_acl() -> None:
        lock = waf.get_web_acl(Name=acl_name, Scope=SCOPE, Id=acl["Id"])["LockToken"]
        waf.delete_web_acl(Name=acl_name, Scope=SCOPE, Id=acl["Id"], LockToken=lock)

    ctx.on_cleanup(_undo(lambda: _until_settled(ctx, _drop_acl), GONE))

    assert UUID.fullmatch(acl["Id"]), f"CreateWebACL returned an Id of length {len(acl['Id'])}"
    acl_prefix = f"arn:aws:wafv2:{ctx.region}:{ctx.account}:regional/webacl/{acl_name}/"
    assert acl["ARN"] == acl_prefix + acl["Id"], (
        f"CreateWebACL returned an ARN not of the form {acl_prefix}<id>: {acl['ARN'][:60]!r}..."
    )

    stage_arn = f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}/stages/{stage}"
    ctx.on_cleanup(_undo(lambda: waf.disassociate_web_acl(ResourceArn=stage_arn), GONE))
    _until_settled(ctx, lambda: waf.associate_web_acl(WebACLArn=acl["ARN"], ResourceArn=stage_arn),
                   budget_s=420.0)

    blocked = _settle(ctx, url, {"id": INJECTION}, 403, "the injection in the inspected argument")
    assert blocked == BLOCKED, f"the blocked request was answered with {blocked[:200]!r}"

    for query in ({"id": "1001"}, {"note": INJECTION}, {"id": "1001", "note": INJECTION}):
        status, text = _get(ctx, url, query)
        assert status == 200 and marker in text, (
            f"{sorted(query)!r} carries no injection in 'id' yet answered {status!r}: {text[:120]!r}"
        )

    status, text = _get(ctx, url, {"note": "plain", "id": INJECTION})
    assert (status, text) == (403, BLOCKED), (
        f"the injection in 'id' beside a plain argument answered {status!r}: {text[:120]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
