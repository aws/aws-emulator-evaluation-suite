"""bot-control-common-blocks-an-http-library-agent-and-its-signal-label-drives-a-custom-status."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bot-control-common-blocks-an-http-library-agent-and-its-signal-label-drives-a-custom-status"
GROUP = "managed-rules"
SERVICES = ["apigateway", "wafv2"]

SCOPE = "REGIONAL"
LIBRARY_AGENT = "python-requests/2.32.3"
BROWSER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)
BROWSER_HEADERS = {
    "User-Agent": BROWSER_AGENT,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}
SIGNAL_LABEL = "awswaf:managed:aws:bot-control:signal:non_browser_user_agent"
CUSTOM_STATUS = 418
GROUP_RULE = "botcontrolgroup"
LABEL_RULE = "nonbrowsersignal"

_ASSOCIATE_BUDGET_S = 420.0
_EDGE_BUDGET_S = 360.0
_SAMPLE_BUDGET_S = 420.0
_CLEANUP_WAIT_S = 240.0


def _visibility(metric):
    return {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": metric}


def _until(ctx, budget_s, read, done, what):
    """Read until done(value); back off from 2 s to 15 s; raise naming the last value."""
    end = time.monotonic() + max(60.0, min(budget_s, (ctx.time_left() or budget_s) - 30.0))
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= end:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last={value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _get(ctx, url, headers):
    try:
        r = requests.get(url, headers=headers, timeout=20, verify=ctx.http_verify)
    except requests.RequestException as exc:
        return (None, f"transport error: {type(exc).__name__}")
    return (r.status_code, r.text)


def _settled(ctx, url, headers, status, what, runs=3):
    """Poll the stage until `runs` successive answers carry `status`; returns the last answer."""
    seen = []

    def read():
        answer = _get(ctx, url, headers)
        seen.append(answer[0])
        return answer

    def done(_answer):
        return len(seen) >= runs and all(s == status for s in seen[-runs:])

    try:
        return _until(ctx, _EDGE_BUDGET_S, read, done, what)
    except AssertionError as exc:
        raise AssertionError(f"{what}: statuses seen {seen[-15:]!r}") from exc


def _put_web_acl(w, name, acl_id, rules):
    token = w.get_web_acl(Name=name, Scope=SCOPE, Id=acl_id)["LockToken"]
    w.update_web_acl(Name=name, Scope=SCOPE, Id=acl_id, LockToken=token,
                     DefaultAction={"Allow": {}}, Rules=rules,
                     VisibilityConfig=_visibility(name))


def _drop_web_acl(ctx, w, name, acl_id):
    """Delete the web ACL; WAF can still report it associated just after the disassociation."""
    end = time.monotonic() + max(30.0, min(_CLEANUP_WAIT_S, (ctx.time_left() or 60.0) - 5.0))
    pause = 2.0
    for _ in range(10):
        try:
            token = w.get_web_acl(Name=name, Scope=SCOPE, Id=acl_id)["LockToken"]
            w.delete_web_acl(Name=name, Scope=SCOPE, Id=acl_id, LockToken=token)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code not in ("WAFAssociatedItemException", "WAFOptimisticLockException") or \
                    time.monotonic() >= end:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError(f"web ACL {name} still present after 10 delete attempts")


def _drop_rest_api(ctx, ag, api_id):
    """DeleteRestApi is rate limited per account; back off on TooManyRequests only."""
    end = time.monotonic() + max(30.0, min(_CLEANUP_WAIT_S, (ctx.time_left() or 60.0) - 5.0))
    pause = 2.0
    for _ in range(10):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or time.monotonic() >= end:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"REST API {api_id} still present after 10 delete attempts")


def _disassociate(w, stage_arn):
    try:
        w.disassociate_web_acl(ResourceArn=stage_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "WAFNonexistentItemException":
            raise


def _samples(w, acl_arn, metric):
    now = datetime.now(timezone.utc)
    return w.get_sampled_requests(
        WebAclArn=acl_arn, RuleMetricName=metric, Scope=SCOPE, MaxItems=100,
        TimeWindow={"StartTime": now - timedelta(minutes=30), "EndTime": now},
    )["SampledRequests"]


def _agent(sample):
    for h in sample["Request"].get("Headers", []):
        if h["Name"].lower() == "user-agent":
            return h["Value"]
    return None


# A browser-agent request served with the same group in place is the control for every refusal.
@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:e2e", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Bot Control at the common level blocks an HTTP-library User-Agent with 403 and serves a browser
    one; overridden to Count, its non-browser signal label drives a later rule's custom status. The
    sampled requests name the matching rule and the status sent, and carry no Labels member."""
    ag = ctx.client("apigateway")
    w = ctx.client("wafv2")
    marker = "served-" + ctx.unique_name("m")[-10:].lower()

    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": "*", "Action": "execute-api:Invoke",
            "Resource": "execute-api:/*",
            "Condition": {"IpAddress": {"aws:SourceIp": ctx.ingress_cidrs()}},
        }],
    }
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-botctl-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        policy=json.dumps(policy),
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_rest_api(ctx, ag, a))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"REST API id has an unexpected shape: {api_id!r}"

    root = next(i["id"] for i in ag.get_resources(restApiId=api_id)["items"] if i["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=root, httpMethod="GET",
                                statusCode="200",
                                responseTemplates={"application/json": json.dumps({"m": marker})})
    deployment = ag.create_deployment(restApiId=api_id)["id"]
    stage = "live"
    ag.create_stage(restApiId=api_id, stageName=stage, deploymentId=deployment)
    url = ctx.api_url(api_id, stage) + "/"
    stage_arn = f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}/stages/{stage}"

    before = _settled(ctx, url, {"User-Agent": LIBRARY_AGENT}, 200,
                      "the stage serving an HTTP-library agent before any web ACL")
    assert marker in before[1], f"the MOCK body was not served: {before!r}"

    bot_group = {
        "Name": GROUP_RULE, "Priority": 0,
        "Statement": {"ManagedRuleGroupStatement": {
            "VendorName": "AWS", "Name": "AWSManagedRulesBotControlRuleSet",
            "ManagedRuleGroupConfigs": [
                {"AWSManagedRulesBotControlRuleSet": {"InspectionLevel": "COMMON"}}],
        }},
        "OverrideAction": {"None": {}},
        "VisibilityConfig": _visibility(GROUP_RULE),
    }
    acl_name = ctx.unique_name("sim2real-xsvc-botctl-")[:128]
    summary = w.create_web_acl(
        Name=acl_name, Scope=SCOPE, DefaultAction={"Allow": {}}, Rules=[bot_group],
        VisibilityConfig=_visibility(acl_name), Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    acl_id, acl_arn = summary["Id"], summary["ARN"]
    ctx.on_cleanup(lambda n=acl_name, i=acl_id: _drop_web_acl(ctx, w, n, i))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", acl_id), (
        f"web ACL id has an unexpected shape: {acl_id!r}")
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:wafv2:{re.escape(ctx.region)}:{ctx.account}:regional/webacl/"
        rf"{re.escape(acl_name)}/{acl_id}", acl_arn), f"web ACL ARN has an unexpected shape: {acl_arn!r}"

    def associate():
        try:
            w.associate_web_acl(WebACLArn=acl_arn, ResourceArn=stage_arn)
            return "associated"
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "WAFUnavailableEntityException":
                raise
            return "unavailable"

    # A stage created seconds earlier is reported unavailable until WAF can see it.
    _until(ctx, _ASSOCIATE_BUDGET_S, associate, lambda s: s == "associated",
           "AssociateWebACL accepting the new stage")
    ctx.on_cleanup(lambda s=stage_arn: _disassociate(w, s))
    bound = w.get_web_acl_for_resource(ResourceArn=stage_arn)["WebACL"]["ARN"]
    assert bound == acl_arn, f"the stage reports another web ACL: {bound!r}"

    blocked = _settled(ctx, url, {"User-Agent": LIBRARY_AGENT}, 403,
                       "Bot Control blocking the HTTP-library agent")
    assert marker not in blocked[1], f"the blocked request reached the MOCK: {blocked!r}"
    served = _settled(ctx, url, BROWSER_HEADERS, 200, "the browser agent served beside the block")
    assert marker in served[1], f"the browser request did not reach the MOCK: {served!r}"

    group_blocks = _until(
        ctx, _SAMPLE_BUDGET_S,
        lambda: [s for s in _samples(w, acl_arn, GROUP_RULE) if _agent(s) == LIBRARY_AGENT],
        lambda found: any(s.get("Action") == "BLOCK" for s in found),
        "a sampled block of the HTTP-library agent under the group rule")
    sample = next(s for s in group_blocks if s.get("Action") == "BLOCK")
    rule = sample.get("RuleNameWithinRuleGroup")
    assert rule == "AWS#AWSManagedRulesBotControlRuleSet#CategoryHttpLibrary", (
        f"the sampled block names another rule: {rule!r}")
    assert "Labels" not in sample, f"the group rule's sample lists labels: {sample['Labels']!r}"

    signal_rule = {
        "Name": LABEL_RULE, "Priority": 1,
        "Statement": {"LabelMatchStatement": {"Scope": "LABEL", "Key": SIGNAL_LABEL}},
        "Action": {"Block": {"CustomResponse": {"ResponseCode": CUSTOM_STATUS}}},
        "VisibilityConfig": _visibility(LABEL_RULE),
    }
    _put_web_acl(w, acl_name, acl_id, [dict(bot_group, OverrideAction={"Count": {}}), signal_rule])
    stored = w.get_web_acl(Name=acl_name, Scope=SCOPE, Id=acl_id)["WebACL"]["Rules"]
    stored_by_name = {r["Name"]: r for r in stored}
    assert stored_by_name[GROUP_RULE]["OverrideAction"] == {"Count": {}}, (
        f"the group override was not stored: {stored_by_name[GROUP_RULE]!r}")
    assert stored_by_name[LABEL_RULE]["Action"] == signal_rule["Action"], (
        f"the label rule action was not stored: {stored_by_name[LABEL_RULE]!r}")

    custom = _settled(ctx, url, {"User-Agent": LIBRARY_AGENT}, CUSTOM_STATUS,
                      "the label rule answering the HTTP-library agent with its custom status")
    assert marker not in custom[1], f"the custom-status request reached the MOCK: {custom!r}"
    still_served = _settled(ctx, url, BROWSER_HEADERS, 200,
                            "the browser agent still served once the label rule is in place")
    assert marker in still_served[1], f"the browser request lost the MOCK body: {still_served!r}"

    label_blocks = _until(
        ctx, _SAMPLE_BUDGET_S,
        lambda: [s for s in _samples(w, acl_arn, LABEL_RULE) if _agent(s) == LIBRARY_AGENT],
        lambda found: any(s.get("ResponseCodeSent") == CUSTOM_STATUS for s in found),
        "a sampled custom-status block under the label rule")
    sample = next(s for s in label_blocks if s.get("ResponseCodeSent") == CUSTOM_STATUS)
    assert sample.get("Action") == "BLOCK", f"the label rule sample action: {sample.get('Action')!r}"
    assert "Labels" not in sample, f"the label rule's sample lists labels: {sample['Labels']!r}"
    assert "RuleNameWithinRuleGroup" not in sample, (
        f"a web ACL rule's sample named a rule-group rule: {sample.get('RuleNameWithinRuleGroup')!r}")
    browser_hits = [s for s in _samples(w, acl_arn, LABEL_RULE) if _agent(s) == BROWSER_AGENT]
    assert browser_hits == [], f"the label rule sampled browser requests: {len(browser_hits)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
