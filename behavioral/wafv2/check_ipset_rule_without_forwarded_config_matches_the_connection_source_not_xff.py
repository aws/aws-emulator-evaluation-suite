"""ipset-rule-without-forwarded-config-matches-the-connection-source-not-xff."""
from __future__ import annotations

import datetime
import ipaddress
import json
import random
import ssl
import string
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ipset-rule-without-forwarded-config-matches-the-connection-source-not-xff"
GROUP = "rule-evaluation"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
GONE = "WAFNonexistentItemException"
#: RFC 5737 documentation addresses: one held by the set, one only ever claimed in a header.
SET_ADDRESS = "203.0.113.9"
CLAIMED_ADDRESS = "198.51.100.7"

# Upper bounds on polls of observable conditions; each is cut to the runner's time left.
_ASSOCIATE_WAIT_S = 300.0  # a fresh stage reads as unavailable to WAF for a while
_EDGE_WAIT_S = 360.0  # a rule or set change reaches the stage's edge unevenly
_SAMPLE_WAIT_S = 300.0  # sampled requests become readable a little after the request


def _suffix(n=8):
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


def _budget_s(ctx, cap_s):
    """cap_s, cut to the runner's remaining time less a margin, never below a floor."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 10.0))


def _visibility(metric):
    return {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": metric}


def _tls(ctx):
    """An SSL context honouring ctx.http_verify (True, False or a CA bundle path)."""
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()  # noqa: S323
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _get(ctx, url, headers):
    """(status, body) of one GET; status None when nothing answered."""
    req = urllib.request.Request(url, method="GET", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20, context=_tls(ctx)) as resp:  # noqa: S310
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError) as exc:
        return None, f"no answer: {exc}"


def _settle(ctx, url, headers, want, what, runs=4):
    """Poll until `runs` successive GETs answer `want`; raises quoting the last statuses."""
    deadline = time.monotonic() + _budget_s(ctx, _EDGE_WAIT_S)
    seen, streak = [], 0
    while streak < runs:
        status, _ = _get(ctx, url, headers)
        seen.append(status)
        streak = streak + 1 if status == want else 0
        if streak < runs:
            if time.monotonic() > deadline:
                raise AssertionError(f"{what}: never {runs}x {want}; last statuses {seen[-10:]!r}")
            time.sleep(2.0)


def _statuses(ctx, url, headers, n=3):
    out = []
    for _ in range(n):
        out.append(_get(ctx, url, headers)[0])
        time.sleep(1.0)
    return out


def _policy(ctx):
    """execute-api:Invoke admitted only from the runner's own egress addresses."""
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": "*", "Action": "execute-api:Invoke",
        "Resource": "execute-api:/*",
        "Condition": {"IpAddress": {"aws:SourceIp": ctx.ingress_cidrs()}}}]})


def _drop_api(ag, api_id):
    """DeleteRestApi is rate limited per account, so a throttled delete backs off and retries."""
    for attempt in range(6):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 5:
                raise
            time.sleep(5.0 * (attempt + 1))


def _mock_api(ctx, ag):
    """A REST API whose GET / answers a MOCK 200 with a run marker; returns (api_id, url, marker)."""
    marker = "served-" + _suffix()
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-wafsrc-"), policy=_policy(ctx),
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _drop_api(ag, api_id))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=root, httpMethod="GET",
                                statusCode="200",
                                responseTemplates={"application/json": json.dumps({"m": marker})})
    ag.create_deployment(restApiId=api_id, stageName="live")
    return api_id, ctx.rest_api_url(api_id, "live"), marker


def _locked_delete(get, delete, name, rid):
    """Delete a WAF entity with a fresh LockToken, waiting out a still-referenced window."""
    for attempt in range(8):
        try:
            token = get(Name=name, Scope=SCOPE, Id=rid)["LockToken"]
            delete(Name=name, Scope=SCOPE, Id=rid, LockToken=token)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == GONE:
                return
            if code not in ("WAFAssociatedItemException", "WAFOptimisticLockException") or attempt == 7:
                raise
            time.sleep(3.0 * (attempt + 1))


def _associate(ctx, w, acl_arn, stage_arn):
    """AssociateWebACL, backing off while WAF still reports the new stage unavailable."""
    deadline = time.monotonic() + _budget_s(ctx, _ASSOCIATE_WAIT_S)
    for attempt in range(10):
        try:
            w.associate_web_acl(WebACLArn=acl_arn, ResourceArn=stage_arn)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != "WAFUnavailableEntityException" or attempt == 9 or time.monotonic() > deadline:
                raise
            time.sleep(min(5.0 * 2 ** attempt, 40.0))

    def _undo():
        try:
            w.disassociate_web_acl(ResourceArn=stage_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != GONE:
                raise

    ctx.on_cleanup(_undo)


def _find_sample(ctx, w, acl_arn, metric, since, tag):
    """The sampled request under `metric` that carries header x-sample-tag: tag."""
    deadline = time.monotonic() + _budget_s(ctx, _SAMPLE_WAIT_S)
    pause = 2.0
    while True:
        now = datetime.datetime.now(datetime.timezone.utc)
        got = w.get_sampled_requests(WebAclArn=acl_arn, RuleMetricName=metric, Scope=SCOPE,
                                     TimeWindow={"StartTime": since, "EndTime": now}, MaxItems=100)
        for s in got.get("SampledRequests", []):
            hdrs = {h["Name"].lower(): h["Value"] for h in s["Request"].get("Headers", [])}
            if hdrs.get("x-sample-tag") == tag:
                return s, hdrs
        if time.monotonic() > deadline:
            raise AssertionError(f"no sample under {metric!r} carried tag {tag!r} in time; "
                                 f"population {got.get('PopulationSize')!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:e2e", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """With no IPSetForwardedIPConfig an IP set rule matches the connection's source address: a
    listed address claimed in X-Forwarded-For is served, a listed source is blocked, and the
    sample reports the source address as Request.ClientIP, not the claimed one.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-forwarded-ip-address.html
    """
    ag, w = ctx.client("apigateway"), ctx.client("wafv2")
    sources = [ipaddress.ip_network(c) for c in ctx.ingress_cidrs()]
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    api_id, url, marker = _mock_api(ctx, ag)
    first = _get(ctx, url, {})
    deadline = time.monotonic() + _budget_s(ctx, _EDGE_WAIT_S)
    while first[0] != 200 and time.monotonic() < deadline:
        time.sleep(2.0)
        first = _get(ctx, url, {})
    assert first[0] == 200 and marker in first[1], f"the stage never served its MOCK: {first!r}"

    set_name = ctx.unique_name("sim2real-srcset-")
    ip_set = w.create_ip_set(Name=set_name, Scope=SCOPE, IPAddressVersion="IPV4",
                             Addresses=[f"{SET_ADDRESS}/32"], Description="sim2real source set",
                             Tags=[{"Key": "sim2real", "Value": CHECK}])["Summary"]
    ctx.on_cleanup(lambda: _locked_delete(w.get_ip_set, w.delete_ip_set, set_name, ip_set["Id"]))
    assert ip_set["ARN"].endswith(f"/ipset/{set_name}/{ip_set['Id']}"), ip_set

    acl_name = ctx.unique_name("sim2real-srcacl-")
    ip_metric, live_metric = "srcset" + _suffix(), "liveness" + _suffix()
    rules = [
        {"Name": "source-set", "Priority": 0, "Action": {"Block": {}},
         "Statement": {"IPSetReferenceStatement": {"ARN": ip_set["ARN"]}},
         "VisibilityConfig": _visibility(ip_metric)},
        # A header-only rule, so the ACL is shown live at the edge before any served answer counts.
        {"Name": "liveness", "Priority": 1, "Action": {"Block": {}},
         "Statement": {"ByteMatchStatement": {
             "SearchString": b"on", "FieldToMatch": {"SingleHeader": {"Name": "x-liveness"}},
             "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
             "PositionalConstraint": "EXACTLY"}},
         "VisibilityConfig": _visibility(live_metric)},
    ]
    acl = None
    for attempt in range(6):
        try:
            acl = w.create_web_acl(Name=acl_name, Scope=SCOPE, DefaultAction={"Allow": {}},
                                   Rules=rules, VisibilityConfig=_visibility("acl" + _suffix()),
                                   Tags=[{"Key": "sim2real", "Value": CHECK}])["Summary"]
            break
        except ClientError as exc:
            # A just-created IP set can read as unavailable to the ACL that references it.
            if exc.response["Error"]["Code"] != "WAFUnavailableEntityException" or attempt == 5:
                raise
            time.sleep(3.0 * (attempt + 1))
    ctx.on_cleanup(lambda: _locked_delete(w.get_web_acl, w.delete_web_acl, acl_name, acl["Id"]))
    assert acl["ARN"].endswith(f"/webacl/{acl_name}/{acl['Id']}"), acl

    _associate(ctx, w, acl["ARN"], f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}/stages/live")
    _settle(ctx, url, {"x-liveness": "on"}, 403, "the associated ACL to block its liveness header")

    claimed = _statuses(ctx, url, {"X-Forwarded-For": SET_ADDRESS})
    assert claimed == [200, 200, 200], (
        f"a listed address claimed only in X-Forwarded-For was blocked, so the rule read the header "
        f"though it has no forwarded-IP config: {claimed!r}")
    body = _get(ctx, url, {"X-Forwarded-For": SET_ADDRESS})
    assert body[0] == 200 and marker in body[1], f"the claimed-address request missed the MOCK: {body!r}"
    plain = _statuses(ctx, url, {})
    assert plain == [200, 200, 200], f"a request from an unlisted source was blocked: {plain!r}"

    token = w.get_ip_set(Name=set_name, Scope=SCOPE, Id=ip_set["Id"])["LockToken"]
    w.update_ip_set(Name=set_name, Scope=SCOPE, Id=ip_set["Id"], LockToken=token,
                    Addresses=[f"{SET_ADDRESS}/32", *ctx.ingress_cidrs()])
    _settle(ctx, url, {}, 403, "the runner's own source address to be blocked once listed")

    tag = "t" + _suffix(12)
    tagged = _get(ctx, url, {"X-Forwarded-For": CLAIMED_ADDRESS, "x-sample-tag": tag})
    assert tagged[0] == 403, (
        f"a listed source claiming an unlisted address in X-Forwarded-For was not blocked: {tagged!r}")

    sample, hdrs = _find_sample(ctx, w, acl["ARN"], ip_metric, since, tag)
    client_ip = sample["Request"]["ClientIP"]
    assert any(ipaddress.ip_address(client_ip) in net for net in sources), (
        f"Request.ClientIP {client_ip!r} is not the runner's source address")
    assert client_ip != CLAIMED_ADDRESS, f"Request.ClientIP took the X-Forwarded-For claim: {client_ip!r}"
    assert hdrs.get("x-forwarded-for", "").split(",")[0].strip() == CLAIMED_ADDRESS, (
        f"the sample did not carry the claimed header: {hdrs!r}")
    assert sample["Action"] == "BLOCK", f"the sample's Action was {sample.get('Action')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
