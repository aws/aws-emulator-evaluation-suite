"""geo-match-forwarded-ip-fallback-and-the-xx-country-label-of-an-unlocated-address."""
from __future__ import annotations

import datetime
import json
import random
import ssl
import string
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "geo-match-forwarded-ip-fallback-and-the-xx-country-label-of-an-unlocated-address"
GROUP = "rule-evaluation"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
GONE = "WAFNonexistentItemException"
#: RFC 5737 address: no location is on record for it.
UNLOCATED = "192.0.2.1"
#: Antarctica: a code no runner's traffic is located in.
GEO_CODE = "AQ"
XX_LABEL = "awswaf:forwardedip:geo:country:XX"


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


def _sample_tags(w, acl_arn, metric, since):
    """{x-sample-tag value: (Action, X-Forwarded-For)} of the samples under `metric`."""
    now = datetime.datetime.now(datetime.timezone.utc)
    got = w.get_sampled_requests(WebAclArn=acl_arn, RuleMetricName=metric, Scope=SCOPE,
                                 TimeWindow={"StartTime": since, "EndTime": now}, MaxItems=100)
    out = {}
    for item in got.get("SampledRequests", []):
        hdrs = {h["Name"].lower(): h["Value"] for h in item["Request"].get("Headers", [])}
        if "x-sample-tag" in hdrs:
            out[hdrs["x-sample-tag"]] = (item.get("Action"), hdrs.get("x-forwarded-for", ""))
    return out


def _await_tag(ctx, w, acl_arn, metric, since, tag):
    """(Action, X-Forwarded-For) of the sample under `metric` tagged `tag`, polled until it appears."""
    deadline = time.monotonic() + _budget_s(ctx, _SAMPLE_WAIT_S)
    pause = 2.0
    while True:
        found = _sample_tags(w, acl_arn, metric, since)
        if tag in found:
            return found[tag]
        assert time.monotonic() < deadline, f"no sample under {metric!r} carried {tag!r}: {sorted(found)!r}"
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _create_acl(ctx, w, rules):
    """A REGIONAL ACL that allows by default; retries while a fresh IP set reads unavailable."""
    name = ctx.unique_name("sim2real-geoacl-")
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

def _put_rules(w, name, acl_id, rules):
    """UpdateWebACL with a freshly read LockToken."""
    token = w.get_web_acl(Name=name, Scope=SCOPE, Id=acl_id)["LockToken"]
    w.update_web_acl(Name=name, Scope=SCOPE, Id=acl_id, LockToken=token,
                     DefaultAction={"Allow": {}}, Rules=rules,
                     VisibilityConfig=_visibility("acl" + _suffix()))


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A geo match on X-Forwarded-For with fallback MATCH blocks a malformed header and an unlocated
    address; with NO_MATCH the malformed one is served while the unlocated one is labelled country XX.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-geo-match.html
    """
    ag, w = ctx.client("apigateway"), ctx.client("wafv2")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    api_id, url, marker = _mock_api(ctx, ag)
    _serving(ctx, url, marker)

    geo_metric, label_metric = "fwdgeo" + _suffix(), "xxlabel" + _suffix()

    def _rules(fallback):
        return [
            {"Name": "forwarded-geo", "Priority": 0, "Action": {"Block": {}},
             "Statement": {"GeoMatchStatement": {
                 "CountryCodes": [GEO_CODE],
                 "ForwardedIPConfig": {"HeaderName": "X-Forwarded-For", "FallbackBehavior": fallback}}},
             "VisibilityConfig": _visibility(geo_metric)},
            {"Name": "country-xx", "Priority": 1, "Action": {"Block": {}},
             "Statement": {"LabelMatchStatement": {"Scope": "LABEL", "Key": XX_LABEL}},
             "VisibilityConfig": _visibility(label_metric)},
        ]

    acl_name, acl = _create_acl(ctx, w, _rules("MATCH"))
    _associate(ctx, w, acl["ARN"], f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}/stages/live")
    _settle(ctx, url, {"X-Forwarded-For": "not-an-ip"}, 403,
            "a malformed X-Forwarded-For to be blocked by the MATCH fallback", runs=6)
    _settle(ctx, url, {"X-Forwarded-For": UNLOCATED}, 403,
            "an address with no location to be blocked", runs=6)

    absent = _statuses(ctx, url, {})
    assert absent == [200, 200, 200], f"a request with no X-Forwarded-For was blocked: {absent!r}"
    served = _get(ctx, url, {})
    assert served[0] == 200 and marker in served[1], f"the header-less request missed the MOCK: {served!r}"

    tag = "m" + _suffix(12)
    tagged = _get(ctx, url, {"X-Forwarded-For": UNLOCATED, "x-sample-tag": tag})
    assert tagged[0] == 403, f"the address with no location was served: {tagged!r}"
    action, xff = _await_tag(ctx, w, acl["ARN"], geo_metric, since, tag)
    assert action == "BLOCK" and xff.split(",")[0].strip() == UNLOCATED, (
        f"the geo rule's sample was {action!r} for X-Forwarded-For {xff.split(',')[0]!r}")

    # Under NO_MATCH the malformed header passes both rules; the unlocated address now reaches
    # the label rule, which matches its awswaf:forwardedip:geo:country:XX label.
    _put_rules(w, acl_name, acl["Id"], _rules("NO_MATCH"))
    _settle(ctx, url, {"X-Forwarded-For": "not-an-ip"}, 200,
            "a malformed X-Forwarded-For to be served under the NO_MATCH fallback", runs=6)
    tag = "n" + _suffix(12)
    unlocated = _statuses(ctx, url, {"X-Forwarded-For": UNLOCATED, "x-sample-tag": tag})
    assert unlocated == [403, 403, 403], (
        f"an address with no location was not caught by the rule matching {XX_LABEL!r}: {unlocated!r}")
    action, xff = _await_tag(ctx, w, acl["ARN"], label_metric, since, tag)
    assert action == "BLOCK" and xff.split(",")[0].strip() == UNLOCATED, (
        f"the XX label rule's sample was {action!r} for X-Forwarded-For {xff.split(',')[0]!r}")
    stored = w.get_web_acl(Name=acl_name, Scope=SCOPE, Id=acl["Id"])["WebACL"]["Rules"][0]
    got = stored["Statement"]["GeoMatchStatement"]["ForwardedIPConfig"]
    assert got == {"HeaderName": "X-Forwarded-For", "FallbackBehavior": "NO_MATCH"}, (
        f"the forwarded-IP config read back as {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
