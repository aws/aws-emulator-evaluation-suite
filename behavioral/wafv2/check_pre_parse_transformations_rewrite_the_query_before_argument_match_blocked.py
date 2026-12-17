"""pre-parse-transformations-rewrite-the-query-before-argument-match-blocked."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pre-parse-transformations-rewrite-the-query-before-argument-match-blocked"
GROUP = "query-normalization"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
_ENFORCE_WAIT_S = 240.0
_STEADY_READS = 5


def _budget_s(ctx, cap_s: float, floor_s: float = 10.0) -> float:
    """A wait's length: cap_s, held inside the runner's remaining time, never below floor_s."""
    left = ctx.time_left()
    return cap_s if left is None else max(floor_s, min(cap_s, left - 30.0))


def _tls(verify):
    if verify is False:
        unverified = ssl.create_default_context()
        unverified.check_hostname = False
        unverified.verify_mode = ssl.CERT_NONE
        return unverified
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _get(ctx, url: str) -> tuple[int, dict, str]:
    """(status, lower-cased headers, body) of a GET; an unreachable stage raises."""
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=20, context=_tls(ctx.http_verify)) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read().decode()
    except urllib.error.URLError as exc:
        raise AssertionError(f"the stage did not answer at {url}: {exc}") from exc


def _mock_stage(ctx) -> tuple[str, str]:
    """A REST API stage served by a MOCK integration, invocable only from the runner's CIDRs."""
    apigw = ctx.client("apigateway")
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": "*",
            "Action": "execute-api:Invoke",
            "Resource": "execute-api:/*",
            "Condition": {"IpAddress": {"aws:SourceIp": ctx.ingress_cidrs()}},
        }],
    }
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-preparse-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        policy=json.dumps(policy),
        tags={"sim2real": "wafv2"},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = apigw.get_resources(restApiId=api_id)["items"][0]["id"]
    proxy = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="{proxy+}")["id"]
    for resource_id in (root, proxy):
        apigw.put_method(restApiId=api_id, resourceId=resource_id, httpMethod="ANY",
                         authorizationType="NONE")
        apigw.put_integration(restApiId=api_id, resourceId=resource_id, httpMethod="ANY",
                              type="MOCK",
                              requestTemplates={"application/json": '{"statusCode": 200}'})
        apigw.put_method_response(restApiId=api_id, resourceId=resource_id, httpMethod="ANY",
                                  statusCode="200")
        apigw.put_integration_response(restApiId=api_id, resourceId=resource_id,
                                       httpMethod="ANY", statusCode="200",
                                       responseTemplates={"application/json": '{"served": true}'})
    apigw.create_deployment(restApiId=api_id, stageName="live")
    stage_arn = f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}/stages/live"
    return ctx.api_url(api_id, "live"), stage_arn


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_acl(wafv2, name: str, acl_id: str) -> None:
    """Delete the web ACL with a fresh lock token, waiting out a disassociation still settling."""
    for attempt in range(8):
        try:
            token = wafv2.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)["LockToken"]
            wafv2.delete_web_acl(Name=name, Scope=_SCOPE, Id=acl_id, LockToken=token)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code != "WAFAssociatedItemException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))


def _associate(wafv2, acl_arn: str, stage_arn: str) -> None:
    """AssociateWebACL, retried while the new stage is not yet known to WAF."""
    for attempt in range(10):
        try:
            wafv2.associate_web_acl(WebACLArn=acl_arn, ResourceArn=stage_arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "WAFUnavailableEntityException" or attempt == 9:
                raise
            time.sleep(min(2 * 2 ** attempt, 30))


def _until_steady(ctx, url: str, want: int, timeout_s: float) -> None:
    """Poll url until it answers want on _STEADY_READS consecutive reads."""
    deadline = time.monotonic() + timeout_s
    streak, last, pause = 0, None, 2.0
    while True:
        last = _get(ctx, url)[0]
        if last == want:
            streak, pause = streak + 1, 2.0
        else:
            streak, pause = 0, min(pause * 2, 8.0)
        if streak >= _STEADY_READS:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{url} never answered {want} on {_STEADY_READS} reads in a row within "
                f"{timeout_s:.0f}s; last status {last!r}")
        time.sleep(pause)


def _arg_rule(name: str, priority: int, arg: str, value: str, pre_parse: str) -> dict:
    """Block when query argument ``arg`` equals ``value`` after one pre-parse transformation."""
    return {
        "Name": name,
        "Priority": priority,
        "Statement": {"ByteMatchStatement": {
            "SearchString": value.encode(),
            "FieldToMatch": {"SingleQueryArgument": {"Name": arg}},
            "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
            "PreParseTextTransformations": [{"Priority": 0, "Type": pre_parse}],
            "PositionalConstraint": "EXACTLY",
        }},
        "Action": {"Block": {"CustomResponse": {
            "ResponseCode": 403,
            "ResponseHeaders": [{"Name": "x-matched-rule", "Value": name}],
        }}},
        "VisibilityConfig": {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                             "MetricName": name},
    }


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Pre-parse transformations rewrite the raw query before WAF splits it: duplicates combined
    by comma, semicolons as separators and a URL-decoded query each expose an argument that a
    rule then blocks, while the neighbouring queries those rules do not match are served.
    """
    wafv2 = ctx.client("wafv2")
    base, stage_arn = _mock_stage(ctx)

    gate = {
        "Name": "gate", "Priority": 0,
        "Statement": {"ByteMatchStatement": {
            "SearchString": b"/gate", "FieldToMatch": {"UriPath": {}},
            "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
            "PositionalConstraint": "ENDS_WITH"}},
        "Action": {"Block": {}},
        "VisibilityConfig": {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                             "MetricName": "gate"},
    }
    rules = [
        gate,
        _arg_rule("combined", 1, "a", "1,3", "COMBINE_DUPLICATE_QUERY_ARGS_BY_COMMA"),
        _arg_rule("semicolon", 2, "b", "evil", "REPLACE_SEMICOLONS_WITH_AMPERSANDS"),
        _arg_rule("decoded", 3, "c", "evil", "URL_DECODE"),
    ]
    acl_name = ctx.unique_name("sim2real-preparse-acl-")
    summary = wafv2.create_web_acl(
        Name=acl_name, Scope=_SCOPE, DefaultAction={"Allow": {}}, Rules=rules,
        VisibilityConfig={"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                          "MetricName": "preparseacl"},
        Tags=[{"Key": "sim2real", "Value": "wafv2"}],
    )["Summary"]
    ctx.on_cleanup(lambda: _delete_acl(wafv2, acl_name, summary["Id"]))

    stored = wafv2.get_web_acl(Name=acl_name, Scope=_SCOPE, Id=summary["Id"])["WebACL"]["Rules"]
    stored_pre = {
        r["Name"]: r["Statement"]["ByteMatchStatement"].get("PreParseTextTransformations")
        for r in stored if r["Name"] != "gate"
    }
    assert stored_pre == {
        "combined": [{"Priority": 0, "Type": "COMBINE_DUPLICATE_QUERY_ARGS_BY_COMMA"}],
        "semicolon": [{"Priority": 0, "Type": "REPLACE_SEMICOLONS_WITH_AMPERSANDS"}],
        "decoded": [{"Priority": 0, "Type": "URL_DECODE"}],
    }, f"GetWebACL returned pre-parse transformations {stored_pre!r}"

    _associate(wafv2, summary["ARN"], stage_arn)
    ctx.on_cleanup(_teardown(lambda: wafv2.disassociate_web_acl(ResourceArn=stage_arn),
                             "WAFNonexistentItemException"))
    _until_steady(ctx, f"{base}/gate", 403, _budget_s(ctx, _ENFORCE_WAIT_S))

    blocked = {
        "combined": "/q?a=1&x=2&a=3",
        "semicolon": "/q?x=1;b=evil",
        "decoded": "/q?x=1%26c%3Devil",
    }
    for rule, query in blocked.items():
        status, headers, _ = _get(ctx, base + query)
        assert (status, headers.get("x-matched-rule")) == (403, rule), (
            f"GET {query} answered {status!r} with x-matched-rule "
            f"{headers.get('x-matched-rule')!r}, expected 403 from rule {rule!r}")

    served = ["/q?a=1&x=2", "/q?a=1&x=2&a=4", "/q?x=1;b=good", "/q?x=1%26c%3Dgood"]
    for query in served:
        status, headers, body = _get(ctx, base + query)
        assert (status, body) == (200, '{"served": true}'), (
            f"GET {query}, which no rule matches, answered {status!r} with body {body!r} and "
            f"x-matched-rule {headers.get('x-matched-rule')!r}, expected the stage's 200")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
