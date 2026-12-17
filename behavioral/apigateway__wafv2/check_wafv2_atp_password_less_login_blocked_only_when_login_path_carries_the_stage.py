"""wafv2-atp-password-less-login-blocked-only-when-login-path-carries-the-stage."""
from __future__ import annotations

import json
import re
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "wafv2-atp-password-less-login-blocked-only-when-login-path-carries-the-stage"
GROUP = "fraud-control"
SERVICES = ["apigateway", "wafv2"]

SCOPE = "REGIONAL"
ATP_GROUP = "AWSManagedRulesATPRuleSet"
ATP_RULE = "SignalMissingCredential"
LOGIN_PATH = "/login"
PROBE_HEADER = "x-edge-probe"
CASE_HEADER = "x-login-case"

# Bounds on polls for observable conditions; none is an asserted deadline.
_ASSOCIATE_WAIT_S = 360.0
_EDGE_WAIT_S = 420.0
_SAMPLE_WAIT_S = 420.0
_FLOOR_S = 30.0

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_GW_ID = re.compile(r"^[a-z0-9]{10}$")
_GW_CHILD_ID = re.compile(r"^[a-z0-9]{6,10}$")


def _wait_s(ctx, cap_s: float) -> float:
    """A poll bound: the cap, held under the time the run has left, never below the floor."""
    return max(_FLOOR_S, min(cap_s, (ctx.time_left() or 900.0) - 120.0))


def _visibility(metric: str) -> dict:
    return {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": metric}


def _gone_on(undo, *not_found: str):
    """A teardown that treats only the resource's own not-found codes as already deleted."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return _run


def _call(method: str, url: str, *, ctx, body: bytes | None = None, headers=None):
    """One request to the stage: (status, lower-cased headers, body text); status None if unreachable."""
    try:
        resp = requests.request(method, url, data=body, headers=dict(headers or {}),
                                timeout=20, verify=ctx.http_verify)
    except requests.RequestException as exc:
        return None, {}, repr(exc)
    return resp.status_code, {k.lower(): v for k, v in resp.headers.items()}, resp.text


def _until(observe, done, *, bound_s: float, what: str):
    """Repeat ``observe`` until ``done`` holds for its result, backing off from 2 s; raise at the bound."""
    deadline = time.monotonic() + bound_s
    pause = 2.0
    seen = []
    while True:
        last = observe()
        seen.append(last)
        if done(last):
            return last
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"{what} not observed within {bound_s:.0f}s; last {seen[-3:]!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _delete_rest_api(gw, api_id: str) -> None:
    """DeleteRestApi is rate limited per account, so a refused delete is retried a few times."""
    pause = 2.0
    for attempt in range(8):
        try:
            gw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _delete_web_acl(waf, name: str, acl_id: str) -> None:
    """Delete with a fresh lock token, waiting out the association a disassociate is still clearing."""
    pause = 2.0
    for attempt in range(8):
        try:
            token = waf.get_web_acl(Name=name, Scope=SCOPE, Id=acl_id)["LockToken"]
            waf.delete_web_acl(Name=name, Scope=SCOPE, Id=acl_id, LockToken=token)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code not in ("WAFAssociatedItemException", "WAFOptimisticLockException") or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _mock_method(gw, api_id: str, resource_id: str, verb: str, marker: str) -> None:
    gw.put_method(restApiId=api_id, resourceId=resource_id, httpMethod=verb, authorizationType="NONE")
    gw.put_integration(restApiId=api_id, resourceId=resource_id, httpMethod=verb, type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    gw.put_method_response(restApiId=api_id, resourceId=resource_id, httpMethod=verb,
                           statusCode="200")
    gw.put_integration_response(restApiId=api_id, resourceId=resource_id, httpMethod=verb,
                                statusCode="200", selectionPattern="",
                                responseTemplates={"application/json": json.dumps({"served": marker})})


def _associate(waf, acl_arn: str, stage_arn: str, bound_s: float) -> None:
    """WAF reports a stage created moments ago as unavailable for a while; retry only that refusal."""
    deadline = time.monotonic() + bound_s
    pause = 2.0
    for attempt in range(10):
        try:
            waf.associate_web_acl(WebACLArn=acl_arn, ResourceArn=stage_arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "WAFUnavailableEntityException" or attempt == 9:
                raise
            if time.monotonic() + pause > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


def _samples(waf, acl_arn: str, metric: str, since: float) -> list:
    got = waf.get_sampled_requests(
        WebAclArn=acl_arn, RuleMetricName=metric, Scope=SCOPE,
        TimeWindow={"StartTime": since, "EndTime": time.time()}, MaxItems=100,
    )
    return got["SampledRequests"]


def _case_of(sample: dict) -> str:
    for header in sample["Request"].get("Headers", []):
        if header["Name"].lower() == CASE_HEADER:
            return header["Value"]
    return ""


def _rules(login_path: str, probe_value: bytes) -> list:
    """A header probe rule ahead of ATP, so a new configuration is seen live without login attempts."""
    return [
        {
            "Name": "edge-probe", "Priority": 0, "Action": {"Block": {}},
            "Statement": {"ByteMatchStatement": {
                "SearchString": probe_value, "PositionalConstraint": "EXACTLY",
                "FieldToMatch": {"SingleHeader": {"Name": PROBE_HEADER}},
                "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
            }},
            "VisibilityConfig": _visibility("edge-probe"),
        },
        {
            "Name": "atp", "Priority": 1, "OverrideAction": {"None": {}},
            "Statement": {"ManagedRuleGroupStatement": {
                "VendorName": "AWS", "Name": ATP_GROUP,
                "ManagedRuleGroupConfigs": [{"AWSManagedRulesATPRuleSet": {
                    "LoginPath": login_path,
                    "RequestInspection": {
                        "PayloadType": "JSON",
                        "UsernameField": {"Identifier": "/username"},
                        "PasswordField": {"Identifier": "/password"},
                    },
                }}],
            }},
            "VisibilityConfig": _visibility("atp"),
        },
    ]


def _enforced(ctx, url: str, probe_value: str) -> None:
    """Wait until three successive probe requests carrying ``probe_value`` are refused at the stage."""
    streak = {"n": 0}

    def _probe():
        status = _call("GET", url, ctx=ctx, headers={PROBE_HEADER: probe_value})[0]
        streak["n"] = streak["n"] + 1 if status == 403 else 0
        return streak["n"], status

    _until(_probe, lambda r: r[0] >= 3, bound_s=_wait_s(ctx, _EDGE_WAIT_S),
           what=f"three successive probe requests carrying {probe_value!r} refused at the stage")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:e2e",
      "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """ATP matches LoginPath against the stage-prefixed URI WAF sees: under /login a password-less
    login is served; under /<stage>/login it is blocked 403 by SignalMissingCredential, while a
    login carrying both fields is still served.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-atp.html
    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_AWSManagedRulesATPRuleSet.html
    """
    gw = ctx.client("apigateway")
    waf = ctx.client("wafv2")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    started = time.time()

    marker = ctx.unique_name("served-")
    cidrs = ctx.ingress_cidrs()
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": "*", "Action": "execute-api:Invoke",
            "Resource": "execute-api:/*",
            "Condition": {"IpAddress": {"aws:SourceIp": cidrs}},
        }],
    }
    api_id = gw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-atp-"), endpointConfiguration={"types": ["REGIONAL"]},
        policy=json.dumps(policy), tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda a=api_id: _delete_rest_api(gw, a))
    assert _GW_ID.match(api_id), f"CreateRestApi returned an id of unexpected form: {api_id!r}"

    root = next(r["id"] for r in gw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    login_id = gw.create_resource(restApiId=api_id, parentId=root, pathPart=LOGIN_PATH[1:])["id"]
    assert _GW_CHILD_ID.match(login_id), f"CreateResource returned {login_id!r}"
    status_id = gw.create_resource(restApiId=api_id, parentId=root, pathPart="status")["id"]
    assert _GW_CHILD_ID.match(status_id), f"CreateResource returned {status_id!r}"
    _mock_method(gw, api_id, login_id, "POST", marker)
    _mock_method(gw, api_id, status_id, "GET", marker)

    stage = "v" + marker.rsplit("-", 1)[-1][:8].lower()
    deployment_id = gw.create_deployment(restApiId=api_id, stageName=stage)["id"]
    assert _GW_CHILD_ID.match(deployment_id), f"CreateDeployment returned {deployment_id!r}"
    ctx.on_cleanup(_gone_on(lambda a=api_id, s=stage: gw.delete_stage(restApiId=a, stageName=s),
                            "NotFoundException"))

    base = ctx.api_url(api_id, stage)
    login_url = base + LOGIN_PATH
    status_url = base + "/status"
    username_only = json.dumps({"username": "jane.doe@example.com"}).encode()
    both_fields = json.dumps({"username": "jane.doe@example.com",
                              "password": marker.rsplit("-", 1)[-1]}).encode()
    json_type = {"Content-Type": "application/json"}

    # Before any web ACL, the stage serves the probe path to the runner.
    pre = _until(lambda: _call("GET", status_url, ctx=ctx), lambda r: r[0] == 200,
                 bound_s=_wait_s(ctx, 180.0), what=f"GET {status_url} served before WAF")
    assert json.loads(pre[2]) == {"served": marker}, f"the MOCK integration answered {pre[2]!r}"

    acl_name = ctx.unique_name("sim2real-xsvc-atp-acl-")
    summary = waf.create_web_acl(
        Name=acl_name, Scope=SCOPE, DefaultAction={"Allow": {}}, Rules=_rules(LOGIN_PATH, b"one"),
        VisibilityConfig=_visibility("acl-default"), Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    ctx.on_cleanup(lambda n=acl_name, i=summary["Id"]: _delete_web_acl(waf, n, i))
    acl_id, acl_arn = summary["Id"], summary["ARN"]
    assert re.fullmatch(_UUID, acl_id), f"CreateWebACL returned Id {acl_id!r}"
    assert re.fullmatch(
        rf"arn:{partition}:wafv2:{ctx.region}:{ctx.account}:regional/webacl/{acl_name}/{_UUID}",
        acl_arn), f"CreateWebACL returned an ARN of unexpected form: {acl_arn!r}"

    stage_arn = f"arn:{partition}:apigateway:{ctx.region}::/restapis/{api_id}/stages/{stage}"
    _associate(waf, acl_arn, stage_arn, _wait_s(ctx, _ASSOCIATE_WAIT_S))
    ctx.on_cleanup(_gone_on(lambda r=stage_arn: waf.disassociate_web_acl(ResourceArn=r),
                            "WAFNonexistentItemException"))
    bound = waf.get_web_acl_for_resource(ResourceArn=stage_arn)["WebACL"]
    assert bound["ARN"] == acl_arn, f"the stage reports web ACL {bound['ARN']!r}"

    # Phase 1, LoginPath /login: the URI WAF sees is /<stage>/login, so ATP does not inspect it.
    _enforced(ctx, status_url, "one")
    unmatched = _call("POST", login_url, ctx=ctx, body=username_only,
                      headers={**json_type, CASE_HEADER: "unprefixed-path"})
    assert unmatched[0] == 200, (
        f"with LoginPath {LOGIN_PATH!r}, a username-only POST answered {unmatched[0]!r}: "
        f"{unmatched[2][:200]!r}"
    )
    assert json.loads(unmatched[2]) == {"served": marker}, f"it returned {unmatched[2]!r}"

    # Phase 2, LoginPath /<stage>/login: the same password-less login is refused at the stage.
    staged_path = f"/{stage}{LOGIN_PATH}"
    current = waf.get_web_acl(Name=acl_name, Scope=SCOPE, Id=acl_id)
    assert re.fullmatch(_UUID, current["LockToken"]), f"GetWebACL LockToken {current['LockToken']!r}"
    waf.update_web_acl(
        Name=acl_name, Scope=SCOPE, Id=acl_id, LockToken=current["LockToken"],
        DefaultAction={"Allow": {}}, Rules=_rules(staged_path, b"two"),
        VisibilityConfig=_visibility("acl-default"),
    )
    _enforced(ctx, status_url, "two")
    refused = _until(
        lambda: _call("POST", login_url, ctx=ctx, body=username_only,
                      headers={**json_type, CASE_HEADER: "username-only"}),
        lambda r: r[0] != 200, bound_s=_wait_s(ctx, 20.0),
        what=f"a username-only login POST refused with LoginPath {staged_path!r}")
    status, headers, text = refused
    assert status == 403, f"a username-only login POST answered {status!r}: {text[:200]!r}"
    assert json.loads(text) == {"message": "Forbidden"}, (
        f"the refused login's body was {text[:200]!r}, expected the Forbidden message"
    )
    assert headers.get("x-amzn-errortype") == "ForbiddenException", (
        f"the refused login carried x-amzn-ErrorType {headers.get('x-amzn-errortype')!r}"
    )
    assert marker not in text, f"the refused login reached the integration: {text[:200]!r}"

    # Its legal neighbour: the same POST carrying both fields is served by the integration.
    served = _call("POST", login_url, ctx=ctx, body=both_fields,
                   headers={**json_type, CASE_HEADER: "both-fields"})
    assert served[0] == 200, f"a login POST with both fields answered {served[0]!r}: {served[2][:200]!r}"
    assert json.loads(served[2]) == {"served": marker}, f"the served login returned {served[2]!r}"

    # Independent read: the samples name the rule that refused and the default action that served.
    since = started - 60.0
    atp_samples = _until(
        lambda: [s for s in _samples(waf, acl_arn, "atp", since) if _case_of(s) == "username-only"],
        bool, bound_s=_wait_s(ctx, _SAMPLE_WAIT_S),
        what="a sampled request for the username-only login under the atp rule")
    hit = atp_samples[0]
    assert hit["Action"] == "BLOCK", f"the sample reports action {hit['Action']!r}"
    # A managed rule is named <vendor>#<rule group>#<rule> in a sample.
    assert hit["RuleNameWithinRuleGroup"] == f"AWS#{ATP_GROUP}#{ATP_RULE}", (
        f"the sample names rule {hit.get('RuleNameWithinRuleGroup')!r}, expected {ATP_RULE!r}"
    )
    assert (hit["Request"]["Method"], hit["Request"]["URI"]) == ("POST", staged_path), (
        f"the sample describes {hit['Request']['Method']!r} {hit['Request']['URI']!r}"
    )

    by_case = {}

    def _default_samples():
        for s in _samples(waf, acl_arn, "acl-default", since):
            by_case.setdefault(_case_of(s), s)
        return {"unprefixed-path", "both-fields"} <= set(by_case)

    _until(_default_samples, bool, bound_s=_wait_s(ctx, _SAMPLE_WAIT_S),
           what="sampled requests for both served logins under the default action")
    for case in ("unprefixed-path", "both-fields"):
        seen = by_case[case]
        assert seen["Action"] == "ALLOW", f"the {case} login's sample reports {seen['Action']!r}"
        assert (seen["Request"]["Method"], seen["Request"]["URI"]) == ("POST", staged_path), (
            f"the {case} sample describes {seen['Request']['Method']!r} {seen['Request']['URI']!r}"
        )
    terminated = {_case_of(s) for s in _samples(waf, acl_arn, "atp", since)}
    assert not terminated & {"unprefixed-path", "both-fields"}, (
        f"a served login was sampled as terminated by the atp rule group: {sorted(terminated)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
