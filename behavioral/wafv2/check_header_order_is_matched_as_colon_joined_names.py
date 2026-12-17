"""header-order-is-matched-as-colon-joined-names."""
from __future__ import annotations

import http.client
import json
import re
import ssl
import time
import urllib.parse
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "header-order-is-matched-as-colon-joined-names"
GROUP = "rule-evaluation"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
_SERVE_BUDGET_S = 240.0     # the new stage and its resource policy start answering
_ENFORCE_BUDGET_S = 420.0   # an associated web ACL starts deciding requests at the stage
_FLOOR_S = 20.0

_COLON = b"x-first:x-second"
_COMMA = b"x-first,x-second"
_IN_ORDER = [("x-first", "1"), ("x-second", "2")]
_REVERSED = [("x-second", "2"), ("x-first", "1")]


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - _FLOOR_S))


def _ordered(url: str, verify, pairs):
    """(status, body) of a GET whose headers after Host go on the wire exactly as `pairs`."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "https":
        tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
        conn = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=20, context=tls)
    else:
        conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=20)
    try:
        conn.putrequest("GET", parts.path + (f"?{parts.query}" if parts.query else ""),
                        skip_host=True, skip_accept_encoding=True)
        conn.putheader("host", parts.netloc)
        for name, value in pairs:
            conn.putheader(name, value)
        conn.endheaders()
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8", "replace")
    except (OSError, http.client.HTTPException) as exc:
        return None, f"no answer: {exc}"
    finally:
        conn.close()


def _settled(url, verify, want, *, budget_s, what, runs=3, pairs=()):
    """GET until `runs` successive answers carry status `want`; raises with the statuses seen."""
    deadline = time.monotonic() + budget_s
    seen, streak = [], 0
    while True:
        status, body = _ordered(url, verify, pairs)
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
        name=ctx.unique_name("sim2real-wafhdr-"), endpointConfiguration={"types": ["REGIONAL"]},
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


def _rule(search):
    return [{"Name": "headerorder", "Priority": 0, "Action": {"Block": {}},
             "Statement": {"ByteMatchStatement": {
                 "SearchString": search, "PositionalConstraint": "CONTAINS",
                 "FieldToMatch": {"HeaderOrder": {"OversizeHandling": "MATCH"}},
                 "TextTransformations": [{"Priority": 0, "Type": "NONE"}]}},
             "VisibilityConfig": {"SampledRequestsEnabled": True,
                                  "CloudWatchMetricsEnabled": True, "MetricName": "headerorder"}}]


def _set_rules(waf, name, acl_id, rules):
    """UpdateWebACL with a fresh LockToken; the new token proves the change was stored."""
    current = waf.get_web_acl(Name=name, Scope=SCOPE, Id=acl_id)
    out = waf.update_web_acl(
        Name=name, Scope=SCOPE, Id=acl_id, LockToken=current["LockToken"],
        DefaultAction={"Allow": {}}, Rules=rules,
        VisibilityConfig=current["WebACL"]["VisibilityConfig"])
    assert out["NextLockToken"] != current["LockToken"], "UpdateWebACL kept the old LockToken"
    stored = waf.get_web_acl(Name=name, Scope=SCOPE, Id=acl_id)["WebACL"]["Rules"]
    got = stored[0]["Statement"]["ByteMatchStatement"]["SearchString"]
    want = rules[0]["Statement"]["ByteMatchStatement"]["SearchString"]
    assert got == want, f"the stored search string is {got!r}, not {want!r}"


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """HeaderOrder inspects the request's header names joined by colons in the order sent: a
    request sending x-first then x-second is blocked 403 by CONTAINS 'x-first:x-second', and is
    served in the reverse order or when the rule searches for 'x-first,x-second'.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_HeaderOrder.html
    """
    ag = ctx.client("apigateway")
    waf = ctx.client("wafv2")
    marker = "served" + uuid.uuid4().hex[:10]

    api_id, stage = _mock_stage(ctx, ag, marker)
    base = ctx.rest_api_url(api_id, stage) + "/probe"
    served = _settled(base, ctx.http_verify, 200, budget_s=_budget(ctx, _SERVE_BUDGET_S),
                      what="the MOCK stage before any web ACL")
    assert marker in served[1], f"the stage served something else: {served[1][:200]!r}"

    rules = _rule(_COLON)
    acl_name = "sim2real-wafhdr-" + uuid.uuid4().hex[:12]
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
    blocked = _settled(base, ctx.http_verify, 403, pairs=_IN_ORDER,
                       budget_s=_budget(ctx, _ENFORCE_BUDGET_S),
                       what="x-first then x-second under CONTAINS 'x-first:x-second'")
    assert marker not in blocked[1], f"a blocked request reached the MOCK: {blocked[1][:200]!r}"

    flipped = _settled(base, ctx.http_verify, 200, pairs=_REVERSED, budget_s=_budget(ctx, 60.0),
                       what="x-second then x-first under CONTAINS 'x-first:x-second'")
    assert marker in flipped[1], f"the reversed order was not served: {flipped[1][:200]!r}"

    # The same request against a comma-joined search string: the rule no longer matches.
    _set_rules(waf, acl_name, summary["Id"], _rule(_COMMA))
    comma = _settled(base, ctx.http_verify, 200, pairs=_IN_ORDER,
                     budget_s=_budget(ctx, _ENFORCE_BUDGET_S),
                     what="x-first then x-second under CONTAINS 'x-first,x-second'")
    assert marker in comma[1], f"the comma rule's request was not served: {comma[1][:200]!r}"

    _set_rules(waf, acl_name, summary["Id"], _rule(_COLON))
    again = _settled(base, ctx.http_verify, 403, pairs=_IN_ORDER,
                     budget_s=_budget(ctx, _ENFORCE_BUDGET_S),
                     what="x-first then x-second once the colon rule is back")
    assert marker not in again[1], f"the restored rule let it through: {again[1][:200]!r}"

    attached = waf.get_web_acl_for_resource(ResourceArn=stage_arn)["WebACL"]["ARN"]
    assert attached == summary["ARN"], "the stage lost its web ACL while the legs ran"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
