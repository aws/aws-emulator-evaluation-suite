"""api-gateway-body-limit-raised-to-kb-32-lets-a-body-rule-see-past-16-kb."""
from __future__ import annotations

import re
import secrets
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "api-gateway-body-limit-raised-to-kb-32-lets-a-body-rule-see-past-16-kb"
GROUP = "body-inspection"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
STAGE = "intake"
KIB = 1024
BODY_BYTES = 24 * KIB
_WAF_GONE = "WAFNonexistentItemException"


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _payload(token: str, offset: int | None) -> bytes:
    """A JSON body of BODY_BYTES bytes holding ``token`` starting at byte ``offset`` (or nowhere)."""
    head, tail = b'{"pad":"', b'"}'
    room = BODY_BYTES - len(head) - len(tail)
    if offset is None:
        return head + b"z" * room + tail
    before = offset - len(head)
    after = room - before - len(token)
    assert before >= 0 and after >= 0, f"token at {offset} does not fit {BODY_BYTES} bytes"
    return head + b"z" * before + token.encode() + b"z" * after + tail


def _post(url: str, verify, body: bytes) -> int | None:
    """Status of one JSON POST; None when no HTTP answer came back."""
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20, context=_ssl_context(verify)) as resp:
            resp.read()
            return resp.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except (urllib.error.URLError, OSError):
        return None


def _wait_for(ctx, what: str, probe, cap_s: float) -> None:
    """Re-run ``probe`` (first at once, then backing off from 2 s) until it holds."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(cap_s, left - 120.0))
    pause = 2.0
    while not probe():
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _bounded_retry(fn, code: str, attempts: int = 8):
    """``fn()``, re-sent only while it is refused with ``code``, at most ``attempts`` sends."""
    pause = 2.0
    for n in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or n == attempts - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError("unreachable")


def _body_rule(token: str) -> dict:
    return {
        "Name": "body-token",
        "Priority": 0,
        "Action": {"Block": {}},
        "Statement": {"ByteMatchStatement": {
            "SearchString": token.encode(),
            "FieldToMatch": {"Body": {"OversizeHandling": "CONTINUE"}},
            "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
            "PositionalConstraint": "CONTAINS",
        }},
        "VisibilityConfig": {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                             "MetricName": "bodytoken"},
    }


def _remove_acl(waf, name: str, acl_id: str):
    def undo() -> None:
        def once() -> None:
            token = waf.get_web_acl(Name=name, Scope=SCOPE, Id=acl_id)["LockToken"]
            waf.delete_web_acl(Name=name, Scope=SCOPE, Id=acl_id, LockToken=token)
        try:
            _bounded_retry(once, "WAFAssociatedItemException")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _WAF_GONE:
                raise
    return undo


def _remove_api(apigw, api_id: str):
    def undo() -> None:
        try:
            _bounded_retry(lambda: apigw.delete_rest_api(restApiId=api_id),
                           "TooManyRequestsException")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
    return undo


def _unbind(waf, stage_arn: str):
    def undo() -> None:
        try:
            waf.disassociate_web_acl(ResourceArn=stage_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _WAF_GONE:
                raise
    return undo


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """At the 16 KB default an API Gateway stage sends WAF only the first 16 KB of a body, so a body
    rule misses a token 20 KB in; with API_GATEWAY set to KB_32 the same rule blocks it.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-setting-body-inspection-limit.html
    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_RequestBodyAssociatedResourceTypeConfig.html
    """
    waf = ctx.client("wafv2")
    apigw = ctx.client("apigateway")
    name = ctx.unique_name("sim2real-b32-")
    token = f"tok{secrets.token_hex(10)}"
    visibility = {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                  "MetricName": "bodylimit32"}

    acl = waf.create_web_acl(
        Name=name, Scope=SCOPE, DefaultAction={"Allow": {}}, Rules=[_body_rule(token)],
        VisibilityConfig=visibility, Tags=[{"Key": "sim2real", "Value": CHECK}])["Summary"]
    ctx.on_cleanup(_remove_acl(waf, name, acl["Id"]))
    assert re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", acl["Id"]), (
        f"CreateWebACL returned an Id of unexpected form: {acl['Id']!r}")
    assert re.fullmatch(
        rf"arn:[^:]+:wafv2:{re.escape(ctx.region)}:{ctx.account}:regional/webacl/"
        rf"{re.escape(name)}/{re.escape(acl['Id'])}", acl["ARN"]), (
        f"CreateWebACL returned an ARN of unexpected form for {name!r}")

    api_id = apigw.create_rest_api(
        name=name, endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_remove_api(apigw, api_id))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"CreateRestApi id of unexpected form: {api_id!r}"
    root = apigw.get_resources(restApiId=api_id)["items"][0]["id"]
    apigw.put_method(restApiId=api_id, resourceId=root, httpMethod="POST",
                     authorizationType="NONE")
    apigw.put_integration(restApiId=api_id, resourceId=root, httpMethod="POST", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=root, httpMethod="POST",
                              statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=root, httpMethod="POST",
                                   statusCode="200", responseTemplates={"application/json": "{}"})
    apigw.create_deployment(restApiId=api_id, stageName=STAGE)
    partition = acl["ARN"].split(":")[1]
    stage_arn = f"arn:{partition}:apigateway:{ctx.region}::/restapis/{api_id}/stages/{STAGE}"

    # WAF refuses a just-deployed stage as unavailable until it can see it.
    _bounded_retry(lambda: waf.associate_web_acl(WebACLArn=acl["ARN"], ResourceArn=stage_arn),
                   "WAFUnavailableEntityException", attempts=10)
    ctx.on_cleanup(_unbind(waf, stage_arn))

    url = ctx.api_url(api_id, STAGE) + "/"
    verify = ctx.http_verify
    near, far, clean = _payload(token, 1 * KIB), _payload(token, 20 * KIB), _payload(token, None)
    _wait_for(ctx, "the stage to accept a body without the token",
              lambda: _post(url, verify, clean) == 200, 300.0)
    _wait_for(ctx, "the body rule to block a token 1 KB in",
              lambda: _post(url, verify, near) == 403, 420.0)

    missed = _post(url, verify, far)
    assert missed == 200, f"at the 16 KB default a token 20 KB in answered {missed!r}, expected 200"

    current = waf.get_web_acl(Name=name, Scope=SCOPE, Id=acl["Id"])
    assert "AssociationConfig" not in current["WebACL"], (
        f"an undeclared AssociationConfig read {current['WebACL'].get('AssociationConfig')!r}")
    raised = {"RequestBody": {"API_GATEWAY": {"DefaultSizeInspectionLimit": "KB_32"}}}
    waf.update_web_acl(Name=name, Scope=SCOPE, Id=acl["Id"], LockToken=current["LockToken"],
                       DefaultAction={"Allow": {}}, Rules=[_body_rule(token)],
                       VisibilityConfig=visibility, AssociationConfig=raised)
    stored = waf.get_web_acl(Name=name, Scope=SCOPE, Id=acl["Id"])["WebACL"]
    assert stored.get("AssociationConfig") == raised, (
        f"AssociationConfig read back as {stored.get('AssociationConfig')!r}")

    _wait_for(ctx, "KB_32 to let the rule block a token 20 KB in",
              lambda: _post(url, verify, far) == 403, 420.0)
    plain = _post(url, verify, clean)
    assert plain == 200, f"under KB_32 a 24 KB body without the token answered {plain!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
