"""ipset-forwarded-ip-reads-the-source-address-the-edge-forwards-when-the-client-sends-no-header."""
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

CHECK = "ipset-forwarded-ip-reads-the-source-address-the-edge-forwards-when-the-client-sends-no-header"
GROUP = "rule-evaluation"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
GONE = "WAFNonexistentItemException"
#: RFC 5737 documentation addresses: one the set lists, one it does not.
LISTED = "198.51.100.7"
UNLISTED = "203.0.113.9"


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



def _create_acl(ctx, w, rules):
    """A REGIONAL ACL that allows by default; retries while a fresh IP set reads unavailable."""
    name = ctx.unique_name("sim2real-fwdacl-")
    for attempt in range(6):
        try:
            acl = w.create_web_acl(Name=name, Scope=SCOPE, DefaultAction={"Allow": {}},
                                   Rules=rules, VisibilityConfig=_visibility("acl" + _suffix()),
                                   Tags=[{"Key": "sim2real", "Value": CHECK}])["Summary"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "WAFUnavailableEntityException" or attempt == 5:
                raise
            time.sleep(3.0 * (attempt + 1))
    ctx.on_cleanup(lambda: _locked_delete(w.get_web_acl, w.delete_web_acl, name, acl["Id"]))
    assert acl["ARN"].endswith(f"/webacl/{name}/{acl['Id']}"), acl
    return name, acl


def _serving(ctx, url, marker):
    """Poll until the bare stage serves its MOCK body."""
    deadline = time.monotonic() + _budget_s(ctx, _EDGE_WAIT_S)
    got = _get(ctx, url, {})
    while not (got[0] == 200 and marker in got[1]) and time.monotonic() < deadline:
        time.sleep(2.0)
        got = _get(ctx, url, {})
    assert got[0] == 200 and marker in got[1], f"the stage never served its MOCK: {got!r}"


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Behind an API Gateway stage an IP set rule reading X-Forwarded-For (FIRST, fallback MATCH)
    blocks a malformed header, and a request sent without one is matched on the source address.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-forwarded-ip-address.html
    """
    ag, w = ctx.client("apigateway"), ctx.client("wafv2")
    sources = [ipaddress.ip_network(c) for c in ctx.ingress_cidrs()]
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    api_id, url, marker = _mock_api(ctx, ag)
    _serving(ctx, url, marker)

    set_name = ctx.unique_name("sim2real-fwdset-")
    ip_set = w.create_ip_set(Name=set_name, Scope=SCOPE, IPAddressVersion="IPV4",
                             Addresses=[f"{LISTED}/32"], Description="sim2real forwarded set",
                             Tags=[{"Key": "sim2real", "Value": CHECK}])["Summary"]
    ctx.on_cleanup(lambda: _locked_delete(w.get_ip_set, w.delete_ip_set, set_name, ip_set["Id"]))
    assert ip_set["ARN"].endswith(f"/ipset/{set_name}/{ip_set['Id']}"), ip_set

    forwarded = {"HeaderName": "X-Forwarded-For", "Position": "FIRST", "FallbackBehavior": "MATCH"}
    metric = "fwdset" + _suffix()
    acl_name, acl = _create_acl(ctx, w, [{
        "Name": "forwarded-set", "Priority": 0, "Action": {"Block": {}},
        "Statement": {"IPSetReferenceStatement": {"ARN": ip_set["ARN"],
                                                  "IPSetForwardedIPConfig": forwarded}},
        "VisibilityConfig": _visibility(metric)}])
    _associate(ctx, w, acl["ARN"], f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}/stages/live")
    _settle(ctx, url, {"X-Forwarded-For": LISTED}, 403, "a listed forwarded address to be blocked", runs=6)

    malformed = _statuses(ctx, url, {"X-Forwarded-For": "not-an-ip"})
    assert malformed == [403, 403, 403], (
        f"a malformed X-Forwarded-For was not blocked under FallbackBehavior MATCH: {malformed!r}")
    unlisted = _statuses(ctx, url, {"X-Forwarded-For": UNLISTED})
    assert unlisted == [200, 200, 200], f"a valid unlisted forwarded address was blocked: {unlisted!r}"
    absent = _statuses(ctx, url, {})
    assert absent == [200, 200, 200], (
        f"a header-less request from an unlisted source was blocked, as if FallbackBehavior "
        f"applied: {absent!r}")
    served = _get(ctx, url, {})
    assert served[0] == 200 and marker in served[1], f"the header-less request missed the MOCK: {served!r}"

    # Listing the runner's own source address now catches the header-less request.
    token = w.get_ip_set(Name=set_name, Scope=SCOPE, Id=ip_set["Id"])["LockToken"]
    w.update_ip_set(Name=set_name, Scope=SCOPE, Id=ip_set["Id"], LockToken=token,
                    Addresses=[f"{LISTED}/32", *ctx.ingress_cidrs()])
    _settle(ctx, url, {}, 403, "a header-less request to match once its source is listed", runs=6)
    tag = "t" + _suffix(12)
    tagged = _get(ctx, url, {"x-sample-tag": tag})
    assert tagged[0] == 403, f"the header-less request was not blocked: {tagged!r}"
    still = _statuses(ctx, url, {"X-Forwarded-For": UNLISTED})
    assert still == [200, 200, 200], f"an unlisted forwarded address was blocked: {still!r}"

    sample, hdrs = _find_sample(ctx, w, acl["ARN"], metric, since, tag)
    first = hdrs.get("x-forwarded-for", "").split(",")[0].strip()
    assert first and any(ipaddress.ip_address(first) in net for net in sources), (
        f"the inspected X-Forwarded-For does not lead with the source address: {hdrs!r}")
    client_ip = sample["Request"]["ClientIP"]
    assert any(ipaddress.ip_address(client_ip) in net for net in sources), (
        f"Request.ClientIP {client_ip!r} is not the runner's source address")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
