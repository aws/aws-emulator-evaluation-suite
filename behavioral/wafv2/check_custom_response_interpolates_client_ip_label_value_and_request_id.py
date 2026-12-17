"""custom-response-interpolates-client-ip-label-value-and-request-id."""
from __future__ import annotations

import ipaddress
import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-response-interpolates-client-ip-label-value-and-request-id"
GROUP = "custom-response"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
_ENFORCE_WAIT_S = 240.0
_STEADY_READS = 5
_BODY = "blocked; Request ID: ${awswaf:request_id:}"
_REQUEST_ID = re.compile(r"[A-Za-z0-9_-]{15}=")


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


def _classes(text: str) -> list[str]:
    """The character classes text is made of, so a mismatch is reported without its value."""
    return sorted({"digit" if c.isdigit() else "lower" if c.islower()
                   else "upper" if c.isupper() else repr(c) for c in text})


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


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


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
        name=ctx.unique_name("sim2real-interp-"),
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


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A Block rule's custom response resolves ${...} clauses per request: the caller's address,
    the terminal value of a label an earlier Count rule added, and a fresh WAF request id.
    """
    wafv2 = ctx.client("wafv2")
    base, stage_arn = _mock_stage(ctx)

    acl_name = ctx.unique_name("sim2real-interp-acl-")
    tier_clause = f"${{awswaf:{ctx.account}:webacl:{acl_name}:app:tier:}}"
    headers_sent = [
        {"Name": "x-client-ip", "Value": "${awswaf:ip:}"},
        {"Name": "x-tier", "Value": tier_clause},
    ]
    rules = [
        {
            "Name": "label-gold", "Priority": 0,
            "Statement": {"ByteMatchStatement": {
                "SearchString": b"/vip", "FieldToMatch": {"UriPath": {}},
                "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
                "PositionalConstraint": "ENDS_WITH"}},
            "Action": {"Count": {}},
            "RuleLabels": [{"Name": "app:tier:gold"}],
            "VisibilityConfig": {"SampledRequestsEnabled": False,
                                 "CloudWatchMetricsEnabled": False, "MetricName": "labelgold"},
        },
        {
            "Name": "block-gold", "Priority": 1,
            "Statement": {"LabelMatchStatement": {"Scope": "LABEL", "Key": "app:tier:gold"}},
            "Action": {"Block": {"CustomResponse": {
                "ResponseCode": 403,
                "CustomResponseBodyKey": "tierpage",
                "ResponseHeaders": headers_sent,
            }}},
            "VisibilityConfig": {"SampledRequestsEnabled": False,
                                 "CloudWatchMetricsEnabled": False, "MetricName": "blockgold"},
        },
    ]
    summary = wafv2.create_web_acl(
        Name=acl_name, Scope=_SCOPE, DefaultAction={"Allow": {}}, Rules=rules,
        CustomResponseBodies={"tierpage": {"ContentType": "TEXT_PLAIN", "Content": _BODY}},
        VisibilityConfig={"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                          "MetricName": "interpacl"},
        Tags=[{"Key": "sim2real", "Value": "wafv2"}],
    )["Summary"]
    ctx.on_cleanup(lambda: _delete_acl(wafv2, acl_name, summary["Id"]))

    acl = wafv2.get_web_acl(Name=acl_name, Scope=_SCOPE, Id=summary["Id"])["WebACL"]
    block = next(r for r in acl["Rules"] if r["Name"] == "block-gold")
    stored_headers = block["Action"]["Block"]["CustomResponse"]["ResponseHeaders"]
    assert stored_headers == headers_sent, (
        f"GetWebACL returned response headers named {[h.get('Name') for h in stored_headers]!r} "
        f"whose values differ from the ${{...}} clauses sent; they are stored as written")
    assert acl["CustomResponseBodies"]["tierpage"]["Content"] == _BODY, (
        f"GetWebACL returned body {acl['CustomResponseBodies']['tierpage']!r}")

    _associate(wafv2, summary["ARN"], stage_arn)
    ctx.on_cleanup(_teardown(lambda: wafv2.disassociate_web_acl(ResourceArn=stage_arn),
                             "WAFNonexistentItemException"))
    _until_steady(ctx, f"{base}/vip", 403, _budget_s(ctx, _ENFORCE_WAIT_S))

    cidrs = [ipaddress.ip_network(c) for c in ctx.ingress_cidrs()]
    request_ids = []
    for attempt in range(2):
        status, headers, body = _get(ctx, f"{base}/vip")
        assert status == 403, f"GET /vip (request {attempt + 1}) answered {status!r}, expected 403"
        assert headers.get("x-tier") == "gold", (
            f"x-tier was {headers.get('x-tier')!r}, expected the label's terminal value 'gold'")
        client_ip = ipaddress.ip_address(headers.get("x-client-ip", ""))
        assert any(client_ip in net for net in cidrs), (
            f"x-client-ip resolved to an address outside the runner's {len(cidrs)} egress CIDR(s)")
        assert "${" not in body, f"the body still carries an unresolved clause: {body!r}"
        match = re.fullmatch(r"blocked; Request ID: (\S+)", body)
        assert match, f"the body {body!r} is not 'blocked; Request ID: <id>'"
        rid = match.group(1)
        assert _REQUEST_ID.fullmatch(rid), (
            f"the body's request id is {len(rid)} characters of {_classes(rid)!r}, expected "
            f"15 URL-safe base64 characters and '='")
        request_ids.append(match.group(1))
    assert request_ids[0] != request_ids[1], (
        "two blocked requests carried the same request id; the clause resolves per request")

    status, headers, body = _get(ctx, f"{base}/plain")
    assert (status, body) == (200, '{"served": true}'), (
        f"GET /plain, which carries no label, answered {status!r} with {body!r}, expected the "
        f"stage's 200")
    assert "x-tier" not in headers and "x-client-ip" not in headers, (
        f"an allowed request carried the block response's headers: {sorted(headers)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
