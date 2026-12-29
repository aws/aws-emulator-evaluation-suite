"""regex-pattern-set-update-changes-what-the-edge-blocks."""
from __future__ import annotations

import re
import secrets
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "regex-pattern-set-update-changes-what-the-edge-blocks"
GROUP = "rule-evaluation"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
REST_API_ID = re.compile(r"[a-z0-9]{10}")
HEADER = "x-order-ref"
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


def _get(ctx, url: str, ref: str):
    """(status, body) of one GET carrying ``ref`` in the inspected header; status None on no answer."""
    req = urllib.request.Request(url, headers={HEADER: ref})
    try:
        with urllib.request.urlopen(req, timeout=20, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except OSError as exc:
        return None, f"no answer: {exc}"


def _settle(ctx, url: str, ref: str, want: int, what: str, runs: int = 4):
    """Poll until ``runs`` successive answers for ``ref`` are ``want``; the edge updates unevenly."""
    left = ctx.time_left()
    deadline = time.monotonic() + (360.0 if left is None else max(30.0, min(360.0, left - 120)))
    streak, seen = 0, []
    while True:
        status, body = _get(ctx, url, ref)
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
        name=ctx.unique_name("sim2real-rx-edge-"), endpointConfiguration={"types": ["REGIONAL"]},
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


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A rule referencing a regex pattern set blocks only fully matching header values, and an
    UpdateRegexPatternSet alone, with the web ACL untouched, makes the edge block the added pattern.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-regex-pattern-set-match.html
    """
    waf = ctx.client("wafv2")
    apigw = ctx.client("apigateway")
    marker = secrets.token_hex(6)

    api_id, stage = _mock_stage(ctx, apigw, marker)
    url = ctx.rest_api_url(api_id, stage) + "/orders"
    body = _settle(ctx, url, "unset", 200, "the stage before any web ACL")
    assert marker in body, f"the stage did not serve its own integration: {body[:200]!r}"

    set_name = ctx.unique_name("sim2real-rx-set-")
    created = waf.create_regex_pattern_set(
        Name=set_name, Scope=SCOPE, RegularExpressionList=[{"RegexString": "^ord-[0-9]{3}$"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    set_id = created["Id"]

    def _drop_set() -> None:
        lock = waf.get_regex_pattern_set(Name=set_name, Scope=SCOPE, Id=set_id)["LockToken"]
        waf.delete_regex_pattern_set(Name=set_name, Scope=SCOPE, Id=set_id, LockToken=lock)

    ctx.on_cleanup(_undo(lambda: _until_settled(ctx, _drop_set), GONE))

    assert UUID.fullmatch(set_id), f"CreateRegexPatternSet returned an Id of length {len(set_id)}"
    set_prefix = f"arn:aws:wafv2:{ctx.region}:{ctx.account}:regional/regexpatternset/{set_name}/"
    assert created["ARN"] == set_prefix + set_id, (
        f"CreateRegexPatternSet returned an ARN not of the form {set_prefix}<id>: "
        f"{created['ARN'][:60]!r}..."
    )

    acl_name = ctx.unique_name("sim2real-rx-acl-")
    metric = acl_name.replace("-", "")[:128]
    rule = {
        "Name": "refs", "Priority": 0, "Action": {"Block": {}},
        "VisibilityConfig": _visibility("refs"),
        "Statement": {"RegexPatternSetReferenceStatement": {
            "ARN": created["ARN"], "FieldToMatch": {"SingleHeader": {"Name": HEADER}},
            "TextTransformations": [{"Priority": 0, "Type": "NONE"}]}},
    }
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

    blocked = _settle(ctx, url, "ord-123", 403, "a value matching the first pattern")
    assert blocked == BLOCKED, f"the blocked request was answered with {blocked[:200]!r}"
    for ref in ("ord-1234", "xord-123", "ret-456"):
        status, text = _get(ctx, url, ref)
        assert status == 200 and marker in text, (
            f"{ref!r} does not fully match ^ord-[0-9]{{3}}$ yet answered {status!r}: {text[:120]!r}"
        )

    lock = waf.get_regex_pattern_set(Name=set_name, Scope=SCOPE, Id=set_id)["LockToken"]
    waf.update_regex_pattern_set(
        Name=set_name, Scope=SCOPE, Id=set_id, LockToken=lock,
        RegularExpressionList=[{"RegexString": "^ord-[0-9]{3}$"},
                               {"RegexString": "^ret-[0-9]{3}$"}],
    )
    stored = waf.get_regex_pattern_set(Name=set_name, Scope=SCOPE, Id=set_id)["RegexPatternSet"]
    patterns = sorted(r["RegexString"] for r in stored["RegularExpressionList"])
    assert patterns == ["^ord-[0-9]{3}$", "^ret-[0-9]{3}$"], f"the set now holds {patterns!r}"

    blocked = _settle(ctx, url, "ret-456", 403, "a value matching the pattern added by the update")
    assert blocked == BLOCKED, f"the newly blocked request was answered with {blocked[:200]!r}"
    status, text = _get(ctx, url, "ord-123")
    assert (status, text) == (403, BLOCKED), (
        f"the original pattern stopped blocking after the update: {status!r} {text[:120]!r}"
    )
    status, text = _get(ctx, url, "inv-789")
    assert status == 200 and marker in text, (
        f"a value matching neither pattern answered {status!r}: {text[:120]!r}"
    )

    rules = waf.get_web_acl(Name=acl_name, Scope=SCOPE, Id=acl["Id"])["WebACL"]["Rules"]
    ref_arn = rules[0]["Statement"]["RegexPatternSetReferenceStatement"]["ARN"]
    assert ref_arn == created["ARN"] and len(rules) == 1, (
        f"the web ACL's rules changed although only the set was updated: {len(rules)} rule(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
