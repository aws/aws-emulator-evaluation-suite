"""hash-comment-and-forgiving-base64-transformations-decide-the-block."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import ssl
import time
import urllib.error
import urllib.request
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hash-comment-and-forgiving-base64-transformations-decide-the-block"
GROUP = "rule-evaluation"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
_SERVE_BUDGET_S = 240.0     # the new stage and its resource policy start answering
_ENFORCE_BUDGET_S = 420.0   # an associated web ACL starts deciding requests at the stage
_FLOOR_S = 20.0

_MD5 = hashlib.md5(b"evil").digest()  # noqa: S324 - the digest under test, not security
_SHA = hashlib.sha256(b"evil").digest()
# One rule per header: transformation, the search string, the header value sent.
_LEGS = [
    ("x-rc", "REPLACE_COMMENTS", b"e vil", "e/*c*/vil"),
    ("x-rcc", "REMOVE_COMMENTS_CHAR", b"evil", "e/*v*/i--l#"),
    ("x-b64x", "BASE64_DECODE_EXT", b"evil", "ZX.Zp!bA=="),
    ("x-b64", "BASE64_DECODE", b"evil", "ZX.Zp!bA=="),
    ("x-md5", "MD5", _MD5, "evil"),
    ("x-md5hex", "MD5", _MD5.hex().encode(), "evil"),
    ("x-md5b64", "MD5", base64.b64encode(_MD5), "evil"),
    ("x-sha", "SHA256", _SHA, "evil"),
    ("x-shahex", "SHA256", _SHA.hex().encode(), "evil"),
    ("x-shab64", "SHA256", base64.b64encode(_SHA), "evil"),
]
# 403 is True: strict Base64 refuses the stray characters, and the hashes match only as raw
# digest bytes.
_EXPECTED = {"x-rc": True, "x-rcc": True, "x-b64x": True, "x-b64": False,
             "x-md5": True, "x-md5hex": False, "x-md5b64": False,
             "x-sha": True, "x-shahex": False, "x-shab64": False}


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - _FLOOR_S))


def _get(url: str, verify, headers=None):
    """(status, body) of one GET; status None when nothing answered."""
    req = urllib.request.Request(url, headers=headers or {})
    ctx_ssl = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    try:
        with urllib.request.urlopen(req, timeout=20, context=ctx_ssl) as resp:  # noqa: S310
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return None, f"no answer: {exc}"


def _settled(url, verify, want, *, budget_s, what, runs=3, headers=None):
    """GET until `runs` successive answers carry status `want`; raises with the statuses seen."""
    deadline = time.monotonic() + budget_s
    seen, streak = [], 0
    while True:
        status, body = _get(url, verify, headers)
        seen.append(status)
        streak = streak + 1 if status == want else 0
        if streak >= runs:
            return status, body
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: wanted {want} on {runs} successive requests within "
                                 f"{budget_s:.0f}s, statuses were {seen[-15:]!r}")
        time.sleep(2.0)


def _delete_api(ag, api_id):
    """DeleteRestApi is rate-limited per account; back off a bounded number of times."""
    pause = 2.0
    for attempt in range(10):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 40.0)


def _delete_acl(waf, name, acl_id):
    """Delete with a fresh LockToken; an association still clearing is waited out, bounded."""
    pause = 2.0
    for attempt in range(10):
        try:
            token = waf.get_web_acl(Name=name, Scope=SCOPE, Id=acl_id)["LockToken"]
            waf.delete_web_acl(Name=name, Scope=SCOPE, Id=acl_id, LockToken=token)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code not in ("WAFAssociatedItemException", "WAFOptimisticLockException") \
                    or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _disassociate(waf, resource_arn):
    try:
        waf.disassociate_web_acl(ResourceArn=resource_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "WAFNonexistentItemException":
            raise


def _associate(waf, acl_arn, stage_arn):
    """A new stage is briefly unknown to WAF (WAFUnavailableEntityException); back off."""
    pause = 2.0
    for attempt in range(10):
        try:
            waf.associate_web_acl(WebACLArn=acl_arn, ResourceArn=stage_arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "WAFUnavailableEntityException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _mock_stage(ctx, ag, marker):
    """A REST API whose GET /probe is a MOCK answering `marker`, reachable only from the runner."""
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": "*", "Action": "execute-api:Invoke",
        "Resource": "execute-api:/*",
        "Condition": {"IpAddress": {"aws:SourceIp": ctx.ingress_cidrs()}}}]}
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-wafhash-"), endpointConfiguration={"types": ["REGIONAL"]},
        policy=json.dumps(policy), tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda a=api_id: _delete_api(ag, a))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"CreateRestApi id has an unexpected shape: {api_id!r}"
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res = ag.create_resource(restApiId=api_id, parentId=root, pathPart="probe")["id"]
    ag.put_method(restApiId=api_id, resourceId=res, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=res, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=res, httpMethod="GET",
                                statusCode="200", selectionPattern="",
                                responseTemplates={"application/json": json.dumps({"m": marker})})
    deployment = ag.create_deployment(restApiId=api_id)["id"]
    stage = "probe" + uuid.uuid4().hex[:8]
    ag.create_stage(restApiId=api_id, stageName=stage, deploymentId=deployment)
    return api_id, stage


def _rule(header, transform, search, priority):
    metric = "hash" + header.replace("-", "")
    return {"Name": metric, "Priority": priority, "Action": {"Block": {}},
            "Statement": {"ByteMatchStatement": {
                "SearchString": search, "PositionalConstraint": "EXACTLY",
                "FieldToMatch": {"SingleHeader": {"Name": header}},
                "TextTransformations": [{"Priority": 0, "Type": transform}]}},
            "VisibilityConfig": {"SampledRequestsEnabled": True,
                                 "CloudWatchMetricsEnabled": True, "MetricName": metric}}


def _verdict(url, verify, marker, *, budget_s, what, headers):
    """True for a settled 403, False for a settled 200 that the MOCK served."""
    deadline = time.monotonic() + budget_s
    seen = []
    while True:
        status, body = _get(url, verify, headers)
        seen.append(status)
        if len(seen) >= 3 and len(set(seen[-3:])) == 1 and seen[-1] in (200, 403):
            if status == 200:
                assert marker in body, f"{what}: a 200 not from the MOCK: {body[:200]!r}"
            return status == 403
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: no settled 200 or 403 within {budget_s:.0f}s, "
                                 f"statuses were {seen[-15:]!r}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """REPLACE_COMMENTS, REMOVE_COMMENTS_CHAR and the forgiving BASE64_DECODE_EXT turn their header
    values into the ByteMatch string and block 403 where strict BASE64_DECODE does not; MD5 and
    SHA256 match only the raw digest bytes, never its hex or Base64 text.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-transformation.html
    """
    ag = ctx.client("apigateway")
    waf = ctx.client("wafv2")
    marker = "served" + uuid.uuid4().hex[:10]

    api_id, stage = _mock_stage(ctx, ag, marker)
    base = ctx.rest_api_url(api_id, stage) + "/probe"
    served = _settled(base, ctx.http_verify, 200, budget_s=_budget(ctx, _SERVE_BUDGET_S),
                      what="the MOCK stage before any web ACL")
    assert marker in served[1], f"the stage served something else: {served[1][:200]!r}"

    rules = [_rule("x-plain", "NONE", b"evil", 0)]
    rules += [_rule(h, t, q, i + 1) for i, (h, t, q, _) in enumerate(_LEGS)]
    acl_name = "sim2real-wafhash-" + uuid.uuid4().hex[:12]
    summary = waf.create_web_acl(
        Name=acl_name, Scope=SCOPE, DefaultAction={"Allow": {}}, Rules=rules,
        VisibilityConfig={"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True,
                          "MetricName": acl_name},
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Summary"]
    ctx.on_cleanup(lambda n=acl_name, i=summary["Id"]: _delete_acl(waf, n, i))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                        summary["Id"]), f"CreateWebACL Id has an unexpected shape: {summary['Id']!r}"
    arn_m = re.fullmatch(rf"arn:(aws[a-z-]*):wafv2:{re.escape(ctx.region)}:\d{{12}}:regional/"
                         rf"webacl/{re.escape(acl_name)}/{summary['Id']}", summary["ARN"])
    assert arn_m, f"CreateWebACL ARN has an unexpected shape: {summary['ARN']!r}"
    stage_arn = f"arn:{arn_m.group(1)}:apigateway:{ctx.region}::/restapis/{api_id}/stages/{stage}"

    _associate(waf, summary["ARN"], stage_arn)
    ctx.on_cleanup(lambda r=stage_arn: _disassociate(waf, r))

    # The untransformed control proves the ACL is deciding requests before any leg is read.
    blocked = _settled(base, ctx.http_verify, 403, headers={"x-plain": "evil"},
                       budget_s=_budget(ctx, _ENFORCE_BUDGET_S),
                       what="x-plain: evil under the NONE rule")
    assert marker not in blocked[1], f"a blocked request reached the MOCK: {blocked[1][:200]!r}"

    ok = _settled(base, ctx.http_verify, 200, headers={h: "good" for h, _, _, _ in _LEGS},
                  budget_s=_budget(ctx, 60.0),
                  what="every header set to a value no transformation turns into its string")
    assert marker in ok[1], f"the unmatched request was not served by the MOCK: {ok[1][:200]!r}"

    got = {h: _verdict(base, ctx.http_verify, marker, headers={h: value},
                       budget_s=_budget(ctx, 60.0), what=f"{h}: {value} under {t}")
           for h, t, _, value in _LEGS}
    assert got == _EXPECTED, f"per-rule outcomes {got!r}, expected {_EXPECTED!r}"

    attached = waf.get_web_acl_for_resource(ResourceArn=stage_arn)["WebACL"]["ARN"]
    assert attached == summary["ARN"], "the stage lost its web ACL while the legs ran"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
