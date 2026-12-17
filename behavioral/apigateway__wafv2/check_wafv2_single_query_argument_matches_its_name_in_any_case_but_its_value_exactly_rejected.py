"""wafv2-single-query-argument-matches-its-name-in-any-case-but-its-value-exactly-rejected."""
from __future__ import annotations

import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "wafv2-single-query-argument-matches-its-name-in-any-case-but-its-value-exactly-rejected"
GROUP = "rejection"
SERVICES = ["apigateway", "wafv2"]

_KEY = "query-refusal"
_REFUSED_TEXT = "query argument value refused"
_REPLY = '{"lookup": "ok"}'


def _cleanup(fn, *missing: str):
    """Teardown for ``fn``: the named not-found codes mean already gone, anything else raises."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in missing:
                return
            raise

    return go


def _fetch(ctx, base: str, query: str) -> tuple[int, str]:
    """GET ``base`` + ``query``, signed with SigV4 for execute-api; (status, body text)."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    env = ctx.subprocess_env()
    key, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert key and secret, "no signing keys were available from ctx.subprocess_env()"
    url = base + query
    signed = AWSRequest(method="GET", url=url, headers={"Accept": "application/json"})
    SigV4Auth(Credentials(key, secret, env.get("AWS_SESSION_TOKEN")), "execute-api",
              ctx.region).add_auth(signed)
    req = urllib.request.Request(signed.url, method="GET", headers=dict(signed.headers.items()))
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 - https stage URL
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _settled(ctx, label: str, check, budget_s: float, runs: int = 2):
    """Repeat ``check()`` -> (ok, seen) until ok ``runs`` times consecutively, else raise."""
    left = ctx.time_left()
    if left is not None:
        budget_s = min(budget_s, max(left - 60.0, 30.0))
    stop = time.monotonic() + budget_s
    good = 0
    while True:
        ok, seen = check()
        good = good + 1 if ok else 0
        if good >= runs:
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{label} did not hold within {budget_s:.0f}s; last saw {seen!r}")
        time.sleep(2.0)


def _bounded(fn, code: str, sends: int = 10):
    """``fn()`` re-sent after growing pauses while AWS answers ``code``, up to ``sends`` times."""
    nap = 2.0
    for i in range(sends):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or i == sends - 1:
                raise
        time.sleep(nap)
        nap = min(nap * 2, 60.0)
    raise AssertionError("unreachable")


def _rules(transform: str) -> list[dict]:
    """One Block rule: the ``Region`` query argument's value, after ``transform``, is ``blocked``."""
    return [{
        "Name": "region-argument",
        "Priority": 0,
        "Statement": {"ByteMatchStatement": {
            "SearchString": b"blocked",
            "FieldToMatch": {"SingleQueryArgument": {"Name": "Region"}},
            "TextTransformations": [{"Priority": 0, "Type": transform}],
            "PositionalConstraint": "EXACTLY",
        }},
        "Action": {"Block": {"CustomResponse": {"ResponseCode": 403,
                                                "CustomResponseBodyKey": _KEY}}},
        "VisibilityConfig": {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                             "MetricName": "regionarg"},
    }]


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A SingleQueryArgument rule finds its argument whatever the case of the name, but compares
    the value byte for byte until a LOWERCASE transformation is added to the rule.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-fields-list.html
    """
    apigw = ctx.client("apigateway")
    waf = ctx.client("wafv2")

    api_id = apigw.create_rest_api(name=ctx.unique_name("sim2real-xsvc-querywaf-"),
                                   endpointConfiguration={"types": ["REGIONAL"]},
                                   tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_cleanup(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    leaf = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="lookup")["id"]
    apigw.put_method(restApiId=api_id, resourceId=leaf, httpMethod="GET",
                     authorizationType="AWS_IAM")
    apigw.put_integration(restApiId=api_id, resourceId=leaf, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=leaf, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=leaf, httpMethod="GET",
                                   statusCode="200",
                                   responseTemplates={"application/json": _REPLY})
    apigw.create_deployment(restApiId=api_id, stageName="api")
    base = ctx.api_url(api_id, "api") + "/lookup"
    stage_arn = f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}/stages/api"

    refused, served = (403, _REFUSED_TEXT), (200, _REPLY)
    hit = "?region=blocked"

    first = _settled(ctx, "the stage serving its MOCK reply",
                     lambda: (lambda r: (r == served, r))(_fetch(ctx, base, hit)), 180.0, 1)
    assert first == served, f"with no web ACL ?region=blocked must be served, got {first!r}"

    name = ctx.unique_name("sim2real-xsvc-querywaf-")
    vis = {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
           "MetricName": "queryacl"}
    bodies = {_KEY: {"ContentType": "TEXT_PLAIN", "Content": _REFUSED_TEXT}}
    made = waf.create_web_acl(Name=name, Scope="REGIONAL", DefaultAction={"Allow": {}},
                              Rules=_rules("NONE"), VisibilityConfig=vis,
                              CustomResponseBodies=bodies,
                              Tags=[{"Key": "sim2real", "Value": CHECK}])["Summary"]
    acl_id, acl_arn = made["Id"], made["ARN"]

    def _remove_acl() -> None:
        lock = waf.get_web_acl(Name=name, Scope="REGIONAL", Id=acl_id)["LockToken"]
        _bounded(lambda: waf.delete_web_acl(Name=name, Scope="REGIONAL", Id=acl_id,
                                            LockToken=lock), "WAFAssociatedItemException")

    ctx.on_cleanup(_cleanup(_remove_acl, "WAFNonexistentItemException"))
    _bounded(lambda: waf.associate_web_acl(WebACLArn=acl_arn, ResourceArn=stage_arn),
             "WAFUnavailableEntityException")
    ctx.on_cleanup(_cleanup(lambda: waf.disassociate_web_acl(ResourceArn=stage_arn),
                            "WAFNonexistentItemException"))

    def against_hit(query: str, expected: tuple[int, str]):
        """ok once ``hit`` is refused and ``query`` answers ``expected`` in the same round."""
        def check():
            seen = (_fetch(ctx, base, hit), _fetch(ctx, base, query))
            return seen == (refused, expected), seen
        return check

    seen = _settled(ctx, "the argument name matched in another case",
                    against_hit("?REGION=blocked", refused), 360.0, 3)
    assert seen == (refused, refused), f"?region and ?REGION must both be refused: {seen!r}"
    for query in ("?region=BLOCKED", "?regions=blocked", "?zone=blocked&note=region"):
        seen = _settled(ctx, f"{query} served", against_hit(query, served), 240.0)
        assert seen[1] == served, f"{query} must not match the Region argument rule: {seen!r}"

    acl = waf.get_web_acl(Name=name, Scope="REGIONAL", Id=acl_id)
    waf.update_web_acl(Name=name, Scope="REGIONAL", Id=acl_id, LockToken=acl["LockToken"],
                       DefaultAction={"Allow": {}}, Rules=_rules("LOWERCASE"),
                       VisibilityConfig=vis, CustomResponseBodies=bodies)
    seen = _settled(ctx, "?region=BLOCKED refused once LOWERCASE applies",
                    against_hit("?region=BLOCKED", refused), 360.0, 3)
    assert seen == (refused, refused), f"LOWERCASE must make BLOCKED match: {seen!r}"
    seen = _settled(ctx, "a longer argument name still served",
                    against_hit("?regions=BLOCKED", served), 240.0)
    assert seen[1] == served, f"?regions is a different argument and must pass: {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
