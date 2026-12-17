"""targeted-bot-control-token-absent-label-match-tokenless-browser-request-blocked."""
from __future__ import annotations

import json
import re
import time
import uuid

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "targeted-bot-control-token-absent-label-match-tokenless-browser-request-blocked"
GROUP = "bot-control"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
BOT_GROUP = "AWSManagedRulesBotControlRuleSet"
TOKEN_ABSENT_LABEL = "awswaf:managed:aws:bot-control:TGT_TokenAbsent"
REFUSAL_STATUS = 409
# Added only to verified bots; a rule on it stays silent for a browser request.
VERIFIED_LABEL = "awswaf:managed:aws:bot-control:bot:verified"
DECOY_STATUS = 410
BODY_KEY = "tokenless"
# A desktop browser's request shape, with no cookie of any kind.
BROWSER_HEADERS = {
    "User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                   "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}
ACL_ARN_RE = r"arn:aws:wafv2:{region}:{account}:regional/webacl/{name}/[0-9a-f-]{{36}}"
API_ID_RE = re.compile(r"^[a-z0-9]{10}$")

# Each bounds a poll for an observable condition; none is asserted.
_SERVE_BUDGET_S = 180.0      # a new stage starts serving its MOCK integration
_ASSOCIATE_BUDGET_S = 420.0  # WAF refuses a fresh stage as unavailable for a while
_EDGE_BUDGET_S = 420.0       # a WebACL change reaches the stage's edge
_SAMPLE_BUDGET_S = 300.0     # sampled requests are published after the fact


def _within(ctx, cap_s, floor_s=30.0):
    """A wait bounded by what is left of the check's budget, keeping room for teardown."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - 150.0))


def _poll(fn, done, *, budget_s, interval_s, what):
    """Read until done(value); raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = fn()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not observed within {budget_s:.0f}s; last={value!r}")
        time.sleep(interval_s)


def _get(ctx, url):
    """(status, body) of a browser-shaped GET; status None on a transport error."""
    try:
        r = requests.get(url, headers=BROWSER_HEADERS, timeout=20, verify=ctx.http_verify,
                         allow_redirects=False)
    except requests.RequestException as exc:
        return None, f"transport error: {exc}"
    return r.status_code, r.text


def _settled(ctx, url, status, *, budget_s, what, runs=3):
    """Poll until `runs` successive GETs answer `status`; return the last (status, body)."""
    state = {"run": 0, "seen": []}

    def once():
        got = _get(ctx, url)
        state["seen"].append(got[0])
        state["run"] = state["run"] + 1 if got[0] == status else 0
        return got

    try:
        return _poll(once, lambda _g: state["run"] >= runs, budget_s=budget_s, interval_s=2.0,
                     what=what)
    except AssertionError as exc:
        raise AssertionError(f"{what}: wanted {runs} successive {status}, recent statuses "
                             f"{state['seen'][-15:]!r}") from exc


def _teardown(undo, *not_found):
    """A cleanup running undo(); only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_api(ag, api_id):
    """DeleteRestApi is paced per account, so a throttled delete backs off and retries."""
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
            time.sleep(min(30.0, 2.0 * 2 ** attempt))


def _delete_acl(w, name, acl_id):
    """Delete with a fresh LockToken; a just-removed association can hold the delete briefly."""
    for attempt in range(10):
        try:
            token = w.get_web_acl(Name=name, Scope=SCOPE, Id=acl_id)["LockToken"]
            w.delete_web_acl(Name=name, Scope=SCOPE, Id=acl_id, LockToken=token)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code not in ("WAFAssociatedItemException", "WAFOptimisticLockException") \
                    or attempt == 9:
                raise
            time.sleep(min(20.0, 2.0 * 2 ** attempt))


def _visibility(metric):
    return {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True,
            "MetricName": metric}


def _label_block(name, priority, key, status):
    return {
        "Name": name, "Priority": priority,
        "Statement": {"LabelMatchStatement": {"Scope": "LABEL", "Key": key}},
        "Action": {"Block": {"CustomResponse": {"ResponseCode": status,
                                                "CustomResponseBodyKey": BODY_KEY}}},
        "VisibilityConfig": _visibility(name),
    }


def _rules(with_token_rule):
    """Bot Control TARGETED counting only, a Block on a label this request never gets, and
    optionally a Block on the token-absent label."""
    rules = [
        {
            "Name": "bots", "Priority": 0,
            "Statement": {"ManagedRuleGroupStatement": {
                "VendorName": "AWS", "Name": BOT_GROUP,
                "ManagedRuleGroupConfigs": [{"AWSManagedRulesBotControlRuleSet": {
                    "InspectionLevel": "TARGETED", "EnableMachineLearning": False}}],
            }},
            "OverrideAction": {"Count": {}},
            "VisibilityConfig": _visibility("bots"),
        },
        _label_block("verifiedbot", 1, VERIFIED_LABEL, DECOY_STATUS),
    ]
    if with_token_rule:
        rules.append(_label_block("notoken", 2, TOKEN_ABSENT_LABEL, REFUSAL_STATUS))
    return rules


@tags("axis:rejection", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data", "cap:c7")
def run(ctx) -> None:
    """With Bot Control TARGETED (no ML) counting, a Block on its TGT_TokenAbsent label refuses a
    tokenless browser GET with that rule's custom response while a Block on bot:verified stays
    silent, and the identical GET is served once the token-absent rule is removed.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-bot.html
    """
    ag = ctx.client("apigateway")
    w = ctx.client("wafv2")

    origin_marker = "served-" + uuid.uuid4().hex[:12]
    body_marker = "token required " + uuid.uuid4().hex[:12]
    path_part = "p" + uuid.uuid4().hex[:10]

    # The stage admits only the runner's own source addresses.
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": "*", "Action": "execute-api:Invoke",
        "Resource": "execute-api:/*",
        "Condition": {"IpAddress": {"aws:SourceIp": ctx.ingress_cidrs()}},
    }]}
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-botctl-"), endpointConfiguration={"types": ["REGIONAL"]},
        policy=json.dumps(policy), tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda aid=api_id: _delete_api(ag, aid))
    assert API_ID_RE.match(api_id), f"CreateRestApi returned an id of unexpected shape: {api_id!r}"

    root = next(i["id"] for i in ag.get_resources(restApiId=api_id)["items"] if i["path"] == "/")
    rid = ag.create_resource(restApiId=api_id, parentId=root, pathPart=path_part)["id"]
    ag.put_method(restApiId=api_id, resourceId=rid, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=rid, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=rid, httpMethod="GET",
                                statusCode="200", selectionPattern="",
                                responseTemplates={"application/json": origin_marker})
    deployment = ag.create_deployment(restApiId=api_id)["id"]
    stage = "edge" + uuid.uuid4().hex[:8]
    ag.create_stage(restApiId=api_id, stageName=stage, deploymentId=deployment,
                    tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda s=stage: ag.delete_stage(restApiId=api_id, stageName=s),
                             "NotFoundException"))
    url = ctx.api_url(api_id, stage) + "/" + path_part

    # Control: before any WebACL the browser GET reaches the integration.
    before = _settled(ctx, url, 200, budget_s=_within(ctx, _SERVE_BUDGET_S),
                      what="the stage serving its MOCK integration", runs=1)
    assert before[1] == origin_marker, f"the stage served an unexpected body: {before[1][:200]!r}"

    acl_name = ctx.unique_name("sim2real-botctl-acl-")
    created = w.create_web_acl(
        Name=acl_name, Scope=SCOPE, DefaultAction={"Allow": {}}, Rules=_rules(True),
        VisibilityConfig=_visibility("botctlacl"),
        CustomResponseBodies={BODY_KEY: {"ContentType": "TEXT_PLAIN", "Content": body_marker}},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    acl_id, acl_arn = created["Id"], created["ARN"]
    ctx.on_cleanup(lambda i=acl_id: _delete_acl(w, acl_name, i))
    want_arn = ACL_ARN_RE.format(region=re.escape(ctx.region), account=ctx.account,
                                 name=re.escape(acl_name))
    assert re.fullmatch(want_arn, acl_arn), f"CreateWebACL returned an ARN of unexpected shape: {acl_arn!r}"
    assert re.fullmatch(r"[0-9a-f-]{36}", acl_id), f"unexpected WebACL Id shape: {acl_id!r}"

    stage_arn = f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}/stages/{stage}"

    def associate():
        try:
            w.associate_web_acl(WebACLArn=acl_arn, ResourceArn=stage_arn)
            return "ok"
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "WAFUnavailableEntityException":
                raise
            return exc.response["Error"]["Code"]

    _poll(associate, lambda r: r == "ok", budget_s=_within(ctx, _ASSOCIATE_BUDGET_S),
          interval_s=2.0, what="AssociateWebACL accepting the new stage")
    ctx.on_cleanup(_teardown(lambda: w.disassociate_web_acl(ResourceArn=stage_arn),
                             "WAFNonexistentItemException"))

    # The request carries no token: the token-absent rule refuses it, the verified-bot one does not.
    refused = _settled(ctx, url, REFUSAL_STATUS, budget_s=_within(ctx, _EDGE_BUDGET_S),
                       what="the token-absent label rule refusing the tokenless browser GET")
    assert refused[1] == body_marker, (
        f"the refusal is not the label rule's custom response: {refused[1][:200]!r}")
    assert origin_marker not in refused[1], f"the refused GET reached the integration: {refused!r}"

    stored = w.get_web_acl(Name=acl_name, Scope=SCOPE, Id=acl_id)["WebACL"]
    config = stored["Rules"][0]["Statement"]["ManagedRuleGroupStatement"][
        "ManagedRuleGroupConfigs"][0]["AWSManagedRulesBotControlRuleSet"]
    assert config == {"InspectionLevel": "TARGETED", "EnableMachineLearning": False}, (
        f"GetWebACL does not hold the Bot Control configuration that was sent: {config!r}")

    def samples(metric):
        now = time.time()
        got = w.get_sampled_requests(
            WebAclArn=acl_arn, RuleMetricName=metric, Scope=SCOPE, MaxItems=100,
            TimeWindow={"StartTime": now - 1800, "EndTime": now})
        return [s for s in got["SampledRequests"] if path_part in s["Request"]["URI"]]

    mine = _poll(lambda: samples("notoken"), bool, budget_s=_within(ctx, _SAMPLE_BUDGET_S),
                 interval_s=2.0, what="a sampled request of this path under the label rule")
    sample = mine[0]
    assert sample["Action"] == "BLOCK", f"the sample reports action {sample['Action']!r}"
    assert sample.get("ResponseCodeSent") == REFUSAL_STATUS, (
        f"the sample reports response code {sample.get('ResponseCodeSent')!r}")
    cookies = [h["Value"] for h in sample["Request"]["Headers"] if h["Name"].lower() == "cookie"]
    assert cookies == [], f"the sampled request carried a cookie: {cookies!r}"

    # Remove only the token-absent rule; the group and the verified-bot rule stay.
    lock = w.get_web_acl(Name=acl_name, Scope=SCOPE, Id=acl_id)["LockToken"]
    w.update_web_acl(
        Name=acl_name, Scope=SCOPE, Id=acl_id, LockToken=lock, DefaultAction={"Allow": {}},
        Rules=_rules(False), VisibilityConfig=_visibility("botctlacl"),
        CustomResponseBodies={BODY_KEY: {"ContentType": "TEXT_PLAIN", "Content": body_marker}},
    )
    names = [r["Name"] for r in w.get_web_acl(Name=acl_name, Scope=SCOPE, Id=acl_id)[
        "WebACL"]["Rules"]]
    assert names == ["bots", "verifiedbot"], f"GetWebACL after the update lists {names!r}"
    served = _settled(ctx, url, 200, budget_s=_within(ctx, _EDGE_BUDGET_S),
                      what="the identical GET being served without the token-absent rule")
    assert served[1] == origin_marker, (
        f"the GET without the token-absent rule did not reach the integration: {served[1][:200]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
