"""wafv2-json-body-pointer-rule-blocks-only-its-own-value-and-unparseable-bodies-rejected."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "wafv2-json-body-pointer-rule-blocks-only-its-own-value-and-unparseable-bodies-rejected"
GROUP = "rejection"
SERVICES = ["apigateway", "wafv2"]

_REFUSAL_KEY = "pointer-refusal"
_REFUSAL_TEXT = "request refused: the /role member names a forbidden value"
_MOCK_REPLY = '{"accepted": true}'


def _gone(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean the resource is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _keys(ctx):
    """Access key, secret and token the run signs with, read through ctx's subprocess seam."""
    env = ctx.subprocess_env()
    akid, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert akid and secret, "ctx.subprocess_env() held no key pair to sign stage requests with"
    return akid, secret, env.get("AWS_SESSION_TOKEN")


def _post(ctx, url: str, body: str) -> tuple[int, str]:
    """POST ``body`` to the stage, SigV4-signed for execute-api, and return (status, text)."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    akid, secret, token = _keys(ctx)
    req = AWSRequest(method="POST", url=url, data=body.encode(),
                     headers={"Content-Type": "application/json"})
    SigV4Auth(Credentials(akid, secret, token), "execute-api", ctx.region).add_auth(req)
    raw = urllib.request.Request(url, data=body.encode(), method="POST",
                                 headers=dict(req.headers.items()))
    try:
        with urllib.request.urlopen(raw, timeout=30) as resp:  # noqa: S310 - https stage URL
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _until(ctx, describe: str, probe, budget_s: float, settle: int = 1):
    """Call ``probe()`` until it returns a truthy value ``settle`` times in a row; raise on timeout."""
    left = ctx.time_left()
    if left is not None:
        budget_s = min(budget_s, max(left - 60.0, 30.0))
    deadline = time.monotonic() + budget_s
    streak, last = 0, None
    while True:
        ok, last = probe()
        streak = streak + 1 if ok else 0
        if streak >= settle:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{describe} not observed within {budget_s:.0f}s; last={last!r}")
        time.sleep(2.0)


def _with_backoff(fn, retry_code: str, attempts: int = 10):
    """Run ``fn`` again with backoff while it answers ``retry_code``, at most ``attempts`` times."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != retry_code or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 60.0)
    raise AssertionError("unreachable")


def _build_stage(ctx, apigw) -> tuple[str, str]:
    """A REST API whose POST /orders needs IAM auth and answers a fixed MOCK reply: (id, stage)."""
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-jsonwaf-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_gone(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="orders")["id"]
    apigw.put_method(restApiId=api_id, resourceId=res, httpMethod="POST", authorizationType="AWS_IAM")
    apigw.put_integration(restApiId=api_id, resourceId=res, httpMethod="POST", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=res, httpMethod="POST", statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=res, httpMethod="POST",
                                   statusCode="200",
                                   responseTemplates={"application/json": _MOCK_REPLY})
    stage = "live"
    apigw.create_deployment(restApiId=api_id, stageName=stage)
    return api_id, stage


def _web_acl(ctx, waf) -> tuple[str, str, str]:
    """A REGIONAL web ACL blocking a JSON body whose /role value is exactly ``admin``."""
    name = ctx.unique_name("sim2real-xsvc-jsonwaf-")
    vis = {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False, "MetricName": "jsonrole"}
    rule = {
        "Name": "role-pointer",
        "Priority": 0,
        "Statement": {"ByteMatchStatement": {
            "SearchString": b"admin",
            "FieldToMatch": {"JsonBody": {
                "MatchPattern": {"IncludedPaths": ["/role"]},
                "MatchScope": "VALUE",
                "InvalidFallbackBehavior": "MATCH",
                "OversizeHandling": "CONTINUE",
            }},
            "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
            "PositionalConstraint": "EXACTLY",
        }},
        "Action": {"Block": {"CustomResponse": {"ResponseCode": 403,
                                                "CustomResponseBodyKey": _REFUSAL_KEY}}},
        "VisibilityConfig": dict(vis, MetricName="rolepointer"),
    }
    summary = waf.create_web_acl(
        Name=name, Scope="REGIONAL", DefaultAction={"Allow": {}}, Rules=[rule],
        VisibilityConfig=vis,
        CustomResponseBodies={_REFUSAL_KEY: {"ContentType": "TEXT_PLAIN", "Content": _REFUSAL_TEXT}},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    acl_id, arn = summary["Id"], summary["ARN"]

    def _delete() -> None:
        token = waf.get_web_acl(Name=name, Scope="REGIONAL", Id=acl_id)["LockToken"]
        _with_backoff(lambda: waf.delete_web_acl(Name=name, Scope="REGIONAL", Id=acl_id,
                                                 LockToken=token), "WAFAssociatedItemException")

    ctx.on_cleanup(_gone(_delete, "WAFNonexistentItemException"))
    return name, acl_id, arn


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A JsonBody rule scoped to the /role pointer blocks that value and, with MATCH fallback, an
    unparseable body, while the same word under another key or another /role value reaches the API.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-fields-list.html
    """
    apigw = ctx.client("apigateway")
    waf = ctx.client("wafv2")
    api_id, stage = _build_stage(ctx, apigw)
    url = ctx.api_url(api_id, stage) + "/orders"
    stage_arn = f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}/stages/{stage}"

    allowed = json.dumps({"role": "user", "item": "admin"})
    forbidden = json.dumps({"role": "admin"})
    elsewhere = json.dumps({"note": "admin", "role": "viewer"})
    truncated = '{"role": "user", "item": "unterminated'

    def beside_refusal(body: str, expected: tuple[int, str]):
        """Send the forbidden body and ``body`` back to back: ok once the first is refused and
        the second answers ``expected``, so ``body`` is judged while the rule is in force."""
        def probe():
            pair = (_post(ctx, url, forbidden), _post(ctx, url, body))
            return pair == ((403, _REFUSAL_TEXT), expected), pair
        return probe

    status, text = _until(ctx, "the stage serving its MOCK reply",
                          lambda: (lambda r: (r[0] == 200, r))(_post(ctx, url, forbidden)), 180.0)
    assert (status, text) == (200, _MOCK_REPLY), (
        f"with no web ACL the forbidden body must reach the API: got {(status, text)!r}"
    )

    _, _, acl_arn = _web_acl(ctx, waf)
    _with_backoff(lambda: waf.associate_web_acl(WebACLArn=acl_arn, ResourceArn=stage_arn),
                  "WAFUnavailableEntityException")
    ctx.on_cleanup(_gone(lambda: waf.disassociate_web_acl(ResourceArn=stage_arn),
                         "WAFNonexistentItemException"))
    bound = waf.get_web_acl_for_resource(ResourceArn=stage_arn).get("WebACL") or {}
    assert bound.get("ARN") == acl_arn, (
        f"GetWebACLForResource names {bound.get('ARN')!r} for the stage, not the associated ACL"
    )

    refused = _until(ctx, "the /role=admin body refused at the stage",
                     lambda: (lambda r: (r[0] == 403, r))(_post(ctx, url, forbidden)), 360.0,
                     settle=3)
    assert refused == (403, _REFUSAL_TEXT), (
        f"a /role value of admin must get the rule's custom 403 body, got {refused!r}"
    )

    pair = _until(ctx, "a truncated JSON body refused under MATCH fallback",
                  beside_refusal(truncated, (403, _REFUSAL_TEXT)), 240.0, settle=2)
    assert pair[1] == (403, _REFUSAL_TEXT), (
        f"a body WAF cannot finish parsing must match under MATCH fallback, got {pair[1]!r}"
    )
    pair = _until(ctx, "admin outside the /role pointer served",
                  beside_refusal(allowed, (200, _MOCK_REPLY)), 240.0, settle=2)
    assert pair[1] == (200, _MOCK_REPLY), (
        f"admin outside the /role pointer must not match the rule, got {pair[1]!r}"
    )
    pair = _until(ctx, "admin under an uninspected key served",
                  beside_refusal(elsewhere, (200, _MOCK_REPLY)), 240.0, settle=2)
    assert pair[1] == (200, _MOCK_REPLY), (
        f"admin under a key the pattern does not include must reach the API, got {pair[1]!r}"
    )

    waf.disassociate_web_acl(ResourceArn=stage_arn)
    released = _until(ctx, "the /role=admin body served again after disassociation",
                      lambda: (lambda r: (r[0] == 200, r))(_post(ctx, url, forbidden)), 360.0,
                      settle=3)
    assert released == (200, _MOCK_REPLY), (
        f"once the ACL is disassociated the same body must reach the API, got {released!r}"
    )
    after = waf.get_web_acl_for_resource(ResourceArn=stage_arn).get("WebACL")
    assert after is None, f"the stage still reports a web ACL after disassociation: {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
