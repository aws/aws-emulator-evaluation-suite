"""geo-match-count-rule-labels-every-request-for-a-namespace-label-rule."""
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

CHECK = "geo-match-count-rule-labels-every-request-for-a-namespace-label-rule"
GROUP = "rule-evaluation"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
GONE = "WAFNonexistentItemException"
#: Antarctica: a code no runner's traffic is located in.
GEO_CODE = "AQ"
#: RFC 5737 address, claimed in a header the geo match does not read.
CLAIMED = "198.51.100.7"
COUNTRY_NS = "awswaf:clientip:geo:country:"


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
                return s
        if time.monotonic() > deadline:
            raise AssertionError(f"no sample under {metric!r} carried tag {tag!r} in time; "
                                 f"population {got.get('PopulationSize')!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _create_acl(ctx, w, rules):
    """A REGIONAL ACL that allows by default; retries while a fresh IP set reads unavailable."""
    name = ctx.unique_name("sim2real-nsacl-")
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


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:e2e", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A Count geo match labels every request with its client country whether or not the country
    matches, so a later Block on that label namespace blocks all requests; samples list no label.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-geo-match.html
    """
    ag, w = ctx.client("apigateway"), ctx.client("wafv2")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    api_id, url, marker = _mock_api(ctx, ag)
    _serving(ctx, url, marker)

    ns_metric = "geons" + _suffix()
    namespace_rule = {
        "Name": "country-namespace", "Priority": 1, "Action": {"Block": {}},
        "Statement": {"LabelMatchStatement": {"Scope": "NAMESPACE", "Key": COUNTRY_NS}},
        "VisibilityConfig": _visibility(ns_metric)}
    geo_rule = {
        "Name": "geo-count", "Priority": 0, "Action": {"Count": {}},
        "Statement": {"GeoMatchStatement": {"CountryCodes": [GEO_CODE]}},
        "VisibilityConfig": _visibility("geocount" + _suffix())}
    acl_name, acl = _create_acl(ctx, w, [geo_rule, namespace_rule])
    _associate(ctx, w, acl["ARN"], f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}/stages/live")
    _settle(ctx, url, {}, 403, "every request to be blocked on its country label", runs=6)

    tag = "t" + _suffix(12)
    claimed = _statuses(ctx, url, {"X-Forwarded-For": CLAIMED, "x-sample-tag": tag})
    assert claimed == [403, 403, 403], f"a request was served despite its country label: {claimed!r}"
    sample = _find_sample(ctx, w, acl["ARN"], ns_metric, since, tag)
    assert sample["Action"] == "BLOCK", f"the sample's Action was {sample.get('Action')!r}"
    # Labels lists only labels of matching rules: the Count rule did not match, and the
    # blocking rule adds none, so the geo labels it matched on are not reported.
    labels = sample.get("Labels", [])
    assert labels == [], f"the sample reported labels no matching rule added: {labels!r}"

    # Without the geo match nothing adds a country label, and the same requests are served.
    _put_rules(w, acl_name, acl["Id"], [namespace_rule])
    _settle(ctx, url, {}, 200, "requests to be served once no rule adds a country label", runs=6)
    served = _get(ctx, url, {"X-Forwarded-For": CLAIMED})
    assert served[0] == 200 and marker in served[1], f"the request missed the MOCK: {served!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
