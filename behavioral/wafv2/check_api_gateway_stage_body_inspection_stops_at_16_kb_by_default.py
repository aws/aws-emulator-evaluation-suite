"""api-gateway-stage-body-inspection-stops-at-16-kb-by-default."""
from __future__ import annotations

import http.client
import secrets
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "api-gateway-stage-body-inspection-stops-at-16-kb-by-default"
GROUP = "body-inspection"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
_WAF_GONE = "WAFNonexistentItemException"
# The documented default body inspection limit for an API Gateway stage: 16 KB.
_DEFAULT_LIMIT = 16 * 1024
_STAGE_READY_BUDGET_S = 180.0
_ASSOCIATION_BUDGET_S = 420.0
_RULE_LIVE_BUDGET_S = 360.0
_HEADERS = {"Content-Type": "application/json"}
# The default action answers with its own status and body, so a refusal is told from an IAM 403.
_REFUSED_STATUS = 406


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _post(ctx, url: str, body: bytes, context) -> tuple:
    """(status, text) of one SigV4-signed POST; status is None when no HTTP answer came back."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    signed = AWSRequest(method="POST", url=url, data=body, headers=dict(_HEADERS))
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(signed)
    req = urllib.request.Request(url, data=body, method="POST", headers=dict(signed.headers.items()))
    try:
        with urllib.request.urlopen(req, timeout=30, context=context) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except (OSError, http.client.HTTPException) as exc:
        return None, repr(exc)


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 90.0))


def _until(ctx, probe, done, wanted_s: float, what: str):
    """Call ``probe`` until ``done(result)``; raises naming the last result when time runs out."""
    deadline = time.monotonic() + _cap(ctx, wanted_s)
    while True:
        result = probe()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last answer {result!r}")
        time.sleep(2.0)


def _code(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _delete_rest_api(ag, api_id: str) -> None:
    """DeleteRestApi is rate limited per account, so a refused delete backs off and retries."""
    for attempt in range(10):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            if _code(exc) == "NotFoundException":
                return
            if _code(exc) != "TooManyRequestsException" or attempt == 9:
                raise
            time.sleep(min(40.0, 5.0 * 2 ** attempt))


def _delete_acl(waf, name: str, acl_id: str) -> None:
    """Delete the web ACL with a fresh lock token once WAF no longer counts its association."""
    for attempt in range(10):
        try:
            lock = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)["LockToken"]
            waf.delete_web_acl(Name=name, Scope=_SCOPE, Id=acl_id, LockToken=lock)
            return
        except ClientError as exc:
            if _code(exc) == _WAF_GONE:
                return
            if _code(exc) not in ("WAFAssociatedItemException", "WAFOptimisticLockException"):
                raise
            if attempt == 9:
                raise
            time.sleep(min(30.0, 2.0 * 2 ** attempt))


def _disassociate(waf, resource_arn: str) -> None:
    try:
        waf.disassociate_web_acl(ResourceArn=resource_arn)
    except ClientError as exc:
        if _code(exc) != _WAF_GONE:
            raise


def _associate(ctx, waf, acl_arn: str, stage_arn: str) -> None:
    """A new stage is refused as unavailable until WAF can see it; retry only that code."""
    def attempt():
        try:
            waf.associate_web_acl(WebACLArn=acl_arn, ResourceArn=stage_arn)
            return "associated"
        except ClientError as exc:
            if _code(exc) != "WAFUnavailableEntityException":
                raise
            return _code(exc)

    _until(ctx, attempt, lambda r: r == "associated", _ASSOCIATION_BUDGET_S,
           "AssociateWebACL to accept the new stage")


def _verdict(answer: tuple, served: str, token: str, refusal: str) -> str:
    """Classify one answer: the rule saw the string, WAF refused it, or no web ACL acted yet."""
    status, text = answer
    if status == 200 and f'"by":"{served}"' in text and f'"waf":"{token}"' in text:
        return "seen"
    if status == _REFUSED_STATUS and text == refusal:
        return "refused"
    if status == 200 and f'"by":"{served}"' in text and '"waf":""' in text:
        return "unfiltered"
    return f"unexpected {status!r}: {text[:160]!r}"


def _settled(ctx, url: str, body: bytes, tls, marks: tuple, want: str, what: str):
    """Send ``body`` until WAF acts on it; an answer of the other verdict fails at once."""
    other = {"seen": "refused", "refused": "seen"}[want]

    def once():
        got = _verdict(_post(ctx, url, body, tls), *marks)
        assert got != other and not got.startswith("unexpected"), (
            f"{what} answered {got!r} once the web ACL acted on it, expected {want!r}"
        )
        return got

    return _until(ctx, once, lambda v: v == want, _RULE_LIVE_BUDGET_S, what)


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A web ACL with no AssociationConfig inspects the first 16 KB of an API Gateway stage's body:
    a search string ending at byte 16,384 is matched, the same string starting just past it is not.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-setting-body-inspection-limit.html
    """
    ag = ctx.client("apigateway")
    waf = ctx.client("wafv2")
    tls = _ssl_context(ctx.http_verify)
    served = "served" + secrets.token_hex(6)
    token = "seen" + secrets.token_hex(6)
    refusal = "refused" + secrets.token_hex(6)
    marks = (served, token, refusal)
    needle = ("probe" + secrets.token_hex(8)).encode()

    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-waf-16kb-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda a=api_id: _delete_rest_api(ag, a))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res = ag.create_resource(restApiId=api_id, parentId=root, pathPart="inspect")["id"]
    ag.put_method(restApiId=api_id, resourceId=res, httpMethod="POST",
                  authorizationType="AWS_IAM")
    ag.put_integration(restApiId=api_id, resourceId=res, httpMethod="POST", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=res, httpMethod="POST", statusCode="200")
    # The response names the header WAF inserts into a request its Allow rule admitted.
    echo = f'{{"by":"{served}","waf":"$input.params(\'x-amzn-waf-verdict\')"}}'
    ag.put_integration_response(restApiId=api_id, resourceId=res, httpMethod="POST",
                                statusCode="200", responseTemplates={"application/json": echo})
    stage = "v" + secrets.token_hex(4)
    ag.create_deployment(restApiId=api_id, stageName=stage)
    url = ctx.rest_api_url(api_id, stage).rstrip("/") + "/inspect"
    stage_arn = f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}/stages/{stage}"

    inside = b"a" * (_DEFAULT_LIMIT - len(needle)) + needle
    outside = b"a" * _DEFAULT_LIMIT + needle
    edges = (len(inside), outside.index(needle))
    assert edges == (_DEFAULT_LIMIT, _DEFAULT_LIMIT), f"the string sits at {edges!r}, not 16 KB"

    # The stage serves the oversize body before any web ACL is in front of it.
    first = _until(ctx, lambda: _post(ctx, url, outside, tls), lambda r: r[0] == 200,
                   _STAGE_READY_BUDGET_S, "the new stage to serve")
    assert _verdict(first, *marks) == "unfiltered", (
        f"the stage answered without its own response: {first!r}"
    )

    acl_name = ctx.unique_name("sim2real-waf-16kb-acl-")
    metric = acl_name.replace("-", "")[:100]
    rule = {
        "Name": "admit-needle-in-body", "Priority": 0,
        "Action": {"Allow": {"CustomRequestHandling": {
            "InsertHeaders": [{"Name": "verdict", "Value": token}]}}},
        "Statement": {"ByteMatchStatement": {
            "SearchString": needle, "PositionalConstraint": "CONTAINS",
            "FieldToMatch": {"Body": {"OversizeHandling": "CONTINUE"}},
            "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
        }},
        "VisibilityConfig": {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                             "MetricName": metric + "r"},
    }
    acl = waf.create_web_acl(
        Name=acl_name, Scope=_SCOPE, Rules=[rule],
        DefaultAction={"Block": {"CustomResponse": {
            "ResponseCode": _REFUSED_STATUS, "CustomResponseBodyKey": "refused"}}},
        CustomResponseBodies={"refused": {"ContentType": "TEXT_PLAIN", "Content": refusal}},
        VisibilityConfig={"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                          "MetricName": metric},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    ctx.on_cleanup(lambda n=acl_name, i=acl["Id"]: _delete_acl(waf, n, i))
    _associate(ctx, waf, acl["ARN"], stage_arn)
    ctx.on_cleanup(lambda s=stage_arn: _disassociate(waf, s))

    bound = _until(ctx, lambda: waf.get_web_acl_for_resource(ResourceArn=stage_arn).get("WebACL")
                   or {}, lambda b: b.get("Id") == acl["Id"], 120.0,
                   "GetWebACLForResource to name the associated web ACL")
    assert "AssociationConfig" not in bound, (
        f"a web ACL created without AssociationConfig reads back {bound['AssociationConfig']!r}"
    )

    short = _settled(ctx, url, b'{"x":"' + needle + b'"}', tls, marks, "seen",
                     "a short body holding the string")
    plain = _settled(ctx, url, b'{"x":"nothing"}', tls, marks, "refused",
                     "a short body without the string")
    assert (short, plain) == ("seen", "refused"), f"controls answered {(short, plain)!r}"

    at_limit = _settled(ctx, url, inside, tls, marks, "seen",
                        f"a body whose string ends at byte {_DEFAULT_LIMIT}")
    past_limit = _settled(ctx, url, outside, tls, marks, "refused",
                          f"a body whose string starts at byte {_DEFAULT_LIMIT}")
    assert (at_limit, past_limit) == ("seen", "refused"), (
        f"the 16 KB boundary answered {(at_limit, past_limit)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
