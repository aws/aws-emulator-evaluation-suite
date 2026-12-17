"""wafv2-cookie-rule-inspects-only-its-named-cookies-and-flips-when-excluded-rejected."""
from __future__ import annotations

import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "wafv2-cookie-rule-inspects-only-its-named-cookies-and-flips-when-excluded-rejected"
GROUP = "rejection"
SERVICES = ["apigateway", "wafv2"]

_BODY_KEY = "cookie-refusal"
_BODY_TEXT = "cookie value refused by the web ACL"
_SERVED = '{"profile": "served"}'
_SCOPE = "REGIONAL"


def _gone(undo, *not_found: str):
    """Cleanup wrapper: ``undo()`` may only fail with one of the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _get(ctx, url: str, cookie: str | None) -> tuple[int, str]:
    """A SigV4-signed GET of the stage URL carrying ``cookie`` as its Cookie header."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    env = ctx.subprocess_env()
    akid, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert akid and secret, "ctx.subprocess_env() carried no key pair for signing"
    headers = {"Accept": "application/json"}
    if cookie is not None:
        headers["Cookie"] = cookie
    signed = AWSRequest(method="GET", url=url, headers=headers)
    SigV4Auth(Credentials(akid, secret, env.get("AWS_SESSION_TOKEN")), "execute-api",
              ctx.region).add_auth(signed)
    req = urllib.request.Request(url, method="GET", headers=dict(signed.headers.items()))
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 - https stage URL
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _converge(ctx, what: str, observe, budget_s: float, streak_needed: int = 2):
    """Poll ``observe()`` -> (ok, value) until ok holds ``streak_needed`` times running."""
    left = ctx.time_left()
    if left is not None:
        budget_s = min(budget_s, max(left - 60.0, 30.0))
    deadline = time.monotonic() + budget_s
    streak = 0
    while True:
        ok, value = observe()
        streak = streak + 1 if ok else 0
        if streak >= streak_needed:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached within {budget_s:.0f}s, last {value!r}")
        time.sleep(2.0)


def _retrying(fn, code: str, tries: int = 10):
    """``fn()``, re-sent with exponential backoff while AWS answers ``code`` (bounded)."""
    pause = 2.0
    for n in range(tries):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or n == tries - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)
    raise AssertionError("unreachable")


def _rule(pattern: dict) -> dict:
    """Block a request whose inspected cookie values include exactly ``revoked``."""
    return {
        "Name": "revoked-cookie",
        "Priority": 0,
        "Statement": {"ByteMatchStatement": {
            "SearchString": b"revoked",
            "FieldToMatch": {"Cookies": {"MatchPattern": pattern, "MatchScope": "VALUE",
                                         "OversizeHandling": "CONTINUE"}},
            "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
            "PositionalConstraint": "EXACTLY",
        }},
        "Action": {"Block": {"CustomResponse": {"ResponseCode": 403,
                                                "CustomResponseBodyKey": _BODY_KEY}}},
        "VisibilityConfig": {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                             "MetricName": "revokedcookie"},
    }


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A Cookies rule with IncludedCookies inspects only the named cookie's value; switching the
    same rule to ExcludedCookies inspects every other cookie instead, at the API Gateway stage.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-fields-list.html
    """
    apigw = ctx.client("apigateway")
    waf = ctx.client("wafv2")

    api_id = apigw.create_rest_api(name=ctx.unique_name("sim2real-xsvc-cookiewaf-"),
                                   endpointConfiguration={"types": ["REGIONAL"]},
                                   tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_gone(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    apigw.put_method(restApiId=api_id, resourceId=root, httpMethod="GET",
                     authorizationType="AWS_IAM")
    apigw.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=root, httpMethod="GET",
                                   statusCode="200",
                                   responseTemplates={"application/json": _SERVED})
    apigw.create_deployment(restApiId=api_id, stageName="edge")
    url = ctx.api_url(api_id, "edge")
    stage_arn = f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}/stages/edge"

    named = "session=revoked"
    other = "theme=revoked"
    both = "theme=dark; session=revoked"
    refused = (403, _BODY_TEXT)
    served = (200, _SERVED)

    first = _converge(ctx, "the stage serving its MOCK reply",
                      lambda: (lambda r: (r == served, r))(_get(ctx, url, named)), 180.0, 1)
    assert first == served, f"with no web ACL a revoked session cookie must be served: {first!r}"

    name = ctx.unique_name("sim2real-xsvc-cookiewaf-")
    vis = {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
           "MetricName": "cookieacl"}
    bodies = {_BODY_KEY: {"ContentType": "TEXT_PLAIN", "Content": _BODY_TEXT}}
    summary = waf.create_web_acl(Name=name, Scope=_SCOPE, DefaultAction={"Allow": {}},
                                 Rules=[_rule({"IncludedCookies": ["session"]})],
                                 VisibilityConfig=vis, CustomResponseBodies=bodies,
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["Summary"]
    acl_id, acl_arn = summary["Id"], summary["ARN"]

    def _drop_acl() -> None:
        lock = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)["LockToken"]
        _retrying(lambda: waf.delete_web_acl(Name=name, Scope=_SCOPE, Id=acl_id, LockToken=lock),
                  "WAFAssociatedItemException")

    ctx.on_cleanup(_gone(_drop_acl, "WAFNonexistentItemException"))
    _retrying(lambda: waf.associate_web_acl(WebACLArn=acl_arn, ResourceArn=stage_arn),
              "WAFUnavailableEntityException")
    ctx.on_cleanup(_gone(lambda: waf.disassociate_web_acl(ResourceArn=stage_arn),
                         "WAFNonexistentItemException"))

    def twin(cookie: str, blocked: str, expected: tuple[int, str]):
        """ok once ``blocked`` is refused and ``cookie`` answers ``expected`` in the same round."""
        def observe():
            seen = (_get(ctx, url, blocked), _get(ctx, url, cookie))
            return seen == (refused, expected), seen
        return observe

    got = _converge(ctx, "the session cookie refused", twin(both, named, refused), 360.0, 3)
    assert got == (refused, refused), (
        f"session=revoked, alone or after another cookie, must be refused; got {got!r}"
    )
    got = _converge(ctx, "a revoked value in an uninspected cookie served",
                    twin(other, named, served), 240.0)
    assert got[1] == served, f"theme=revoked is outside IncludedCookies and must pass: {got!r}"
    got = _converge(ctx, "a request with no cookie served", twin(None, named, served), 240.0)
    assert got[1] == served, f"a request without cookies must be served: {got!r}"

    acl = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)
    waf.update_web_acl(Name=name, Scope=_SCOPE, Id=acl_id, LockToken=acl["LockToken"],
                       DefaultAction={"Allow": {}},
                       Rules=[_rule({"ExcludedCookies": ["session"]})],
                       VisibilityConfig=vis, CustomResponseBodies=bodies)
    stored = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)["WebACL"]["Rules"][0]
    pattern = stored["Statement"]["ByteMatchStatement"]["FieldToMatch"]["Cookies"]["MatchPattern"]
    assert pattern == {"ExcludedCookies": ["session"]}, f"stored match pattern is {pattern!r}"

    got = _converge(ctx, "theme=revoked refused once session is excluded",
                    twin(named, other, served), 360.0, 3)
    assert got == (refused, served), (
        f"with ExcludedCookies the theme cookie is inspected and session is not; got {got!r}"
    )
    got = _converge(ctx, "a revoked session after an allowed theme served",
                    twin(both, other, served), 240.0)
    assert got[1] == served, f"theme=dark; session=revoked inspects only theme=dark: {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
