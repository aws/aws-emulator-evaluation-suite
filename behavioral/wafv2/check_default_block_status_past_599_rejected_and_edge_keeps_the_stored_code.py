"""default-block-status-past-599-rejected-and-edge-keeps-the-stored-code."""
from __future__ import annotations

import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "default-block-status-past-599-rejected-and-edge-keeps-the-stored-code"
GROUP = "custom-response"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
_ENFORCE_WAIT_S = 300.0
_STEADY = 4
_VERDICT = "x-default-verdict"
_PASS_HEADER = "x-pass-key"
_PASS_VALUE = "open-sesame"
_SERVED = '{"backend": "reached"}'
_ACL_ID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
_REST_API_ID = re.compile(r"[a-z0-9]{10}")


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _wait_s(ctx, cap_s: float) -> float:
    """cap_s, held inside the runner's remaining time with a margin for cleanup."""
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 60.0))


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _signed_get(ctx, url: str, extra: dict) -> tuple[int, dict, str]:
    """(status, lower-cased headers, body) of a SigV4-signed GET to the stage."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="GET", url=url, headers=dict(extra))
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    raw = urllib.request.Request(url, method="GET", headers=dict(req.headers.items()))
    try:
        with urllib.request.urlopen(raw, timeout=20,
                                    context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read().decode()
    except urllib.error.URLError as exc:
        raise AssertionError(f"the stage did not answer: {exc}") from exc


def _until_blocked_with(ctx, url: str, want: int, budget_s: float) -> tuple[int, dict, str]:
    """Poll an unmatched GET until _STEADY reads in a row carry the default block's header and want."""
    deadline = time.monotonic() + budget_s
    streak, pause, last = 0, 1.0, None
    while True:
        last = _signed_get(ctx, url, {})
        if last[0] == want and _VERDICT in last[1]:
            streak, pause = streak + 1, 1.0
            if streak >= _STEADY:
                return last
        else:
            streak, pause = 0, min(pause * 2, 8.0)
        if time.monotonic() > deadline:
            raise AssertionError(
                f"an unmatched request never answered {want} with {_VERDICT!r} on {_STEADY} "
                f"reads in a row within {budget_s:.0f}s; last status {last[0]!r}, "
                f"headers {sorted(last[1])!r}")
        time.sleep(pause)


def _iam_mock_stage(ctx) -> tuple[str, str]:
    """A REST API stage with IAM authorization over a MOCK integration answering _SERVED."""
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-behav-wafcode-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": "wafv2"},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    assert _REST_API_ID.fullmatch(api_id), f"CreateRestApi returned id {api_id!r}"
    root = apigw.get_resources(restApiId=api_id)["items"][0]["id"]
    apigw.put_method(restApiId=api_id, resourceId=root, httpMethod="GET",
                     authorizationType="AWS_IAM")
    apigw.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET",
                              statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=root, httpMethod="GET",
                                   statusCode="200",
                                   responseTemplates={"application/json": _SERVED})
    apigw.create_deployment(restApiId=api_id, stageName="edge")
    return ctx.api_url(api_id, "edge"), f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}/stages/edge"


def _block(code: int) -> dict:
    return {"Block": {"CustomResponse": {
        "ResponseCode": code,
        "ResponseHeaders": [{"Name": _VERDICT, "Value": f"blocked-{code}"}]}}}


def _delete_acl(wafv2, name: str, acl_id: str) -> None:
    """Delete the web ACL with a fresh lock token, waiting while a disassociation settles."""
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
    """AssociateWebACL, retried while WAF does not yet know the new stage."""
    for attempt in range(10):
        try:
            wafv2.associate_web_acl(WebACLArn=acl_arn, ResourceArn=stage_arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "WAFUnavailableEntityException" or attempt == 9:
                raise
            time.sleep(min(2 * 2 ** attempt, 30))


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A default Block serves its custom status at both ends of 200..599, a 200 without the backend;
    an update to 600 is refused and the edge keeps answering the stored 599.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_CustomResponse.html
    """
    wafv2 = ctx.client("wafv2")
    url, stage_arn = _iam_mock_stage(ctx)

    name = ctx.unique_name("sim2real-behav-wafcode-acl-")
    visibility = {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                  "MetricName": "defaultcode"}
    rules = [{
        "Name": "pass-key", "Priority": 0, "Action": {"Allow": {}},
        "Statement": {"ByteMatchStatement": {
            "SearchString": _PASS_VALUE.encode(),
            "FieldToMatch": {"SingleHeader": {"Name": _PASS_HEADER}},
            "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
            "PositionalConstraint": "EXACTLY"}},
        "VisibilityConfig": {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                             "MetricName": "passkey"},
    }]
    summary = wafv2.create_web_acl(
        Name=name, Scope=_SCOPE, DefaultAction=_block(200), Rules=rules,
        VisibilityConfig=visibility, Tags=[{"Key": "sim2real", "Value": "wafv2"}],
    )["Summary"]
    ctx.on_cleanup(lambda: _delete_acl(wafv2, name, summary["Id"]))
    assert _ACL_ID.fullmatch(summary["Id"]), f"CreateWebACL returned Id {summary['Id']!r}"
    want_arn = (f"arn:aws:wafv2:{ctx.region}:{ctx.account}:regional/webacl/"
                f"{re.escape(name)}/{re.escape(summary['Id'])}")
    assert re.fullmatch(want_arn, summary["ARN"]), f"CreateWebACL returned ARN {summary['ARN']!r}"

    ctx.on_cleanup(_teardown(lambda: wafv2.disassociate_web_acl(ResourceArn=stage_arn),
                             "WAFNonexistentItemException"))
    _associate(wafv2, summary["ARN"], stage_arn)

    status, headers, body = _until_blocked_with(ctx, url, 200, _wait_s(ctx, _ENFORCE_WAIT_S))
    assert headers[_VERDICT] == "blocked-200", f"{_VERDICT} was {headers[_VERDICT]!r}"
    assert body != _SERVED, "a request the default action blocks with 200 reached the backend"

    status, headers, body = _signed_get(ctx, url, {_PASS_HEADER: _PASS_VALUE})
    assert (status, body) == (200, _SERVED), (
        f"the request the Allow rule matches answered {status!r} with {body!r}, not the backend")
    assert _VERDICT not in headers, f"an allowed request carried {_VERDICT}: {sorted(headers)!r}"

    acl = wafv2.get_web_acl(Name=name, Scope=_SCOPE, Id=summary["Id"])
    wafv2.update_web_acl(
        Name=name, Scope=_SCOPE, Id=summary["Id"], LockToken=acl["LockToken"],
        DefaultAction=_block(599), Rules=rules, VisibilityConfig=visibility)
    status, headers, body = _until_blocked_with(ctx, url, 599, _wait_s(ctx, _ENFORCE_WAIT_S))
    assert headers[_VERDICT] == "blocked-599", f"{_VERDICT} was {headers[_VERDICT]!r}"
    assert body != _SERVED, "a request the default action blocks with 599 reached the backend"

    current = wafv2.get_web_acl(Name=name, Scope=_SCOPE, Id=summary["Id"])
    code, message = _error(lambda: wafv2.update_web_acl(
        Name=name, Scope=_SCOPE, Id=summary["Id"], LockToken=current["LockToken"],
        DefaultAction=_block(600), Rules=rules, VisibilityConfig=visibility))
    assert code == "ValidationException", f"an update to status 600 was refused with {code!r}"
    assert message == (
        "1 validation error detected: Value '600' at "
        "'defaultAction.block.customResponse.responseCode' failed to satisfy constraint: "
        "Member must have value less than or equal to 599"), f"the refusal's message was {message!r}"

    after = wafv2.get_web_acl(Name=name, Scope=_SCOPE, Id=summary["Id"])
    stored = after["WebACL"]["DefaultAction"]["Block"]["CustomResponse"]["ResponseCode"]
    assert stored == 599, f"after the refused update GetWebACL holds status {stored!r}, not 599"
    assert after["LockToken"] == current["LockToken"], (
        "the refused update rotated the web ACL's lock token")
    for read in range(_STEADY):
        status, headers, _ = _signed_get(ctx, url, {})
        assert (status, headers.get(_VERDICT)) == (599, "blocked-599"), (
            f"read {read + 1} after the refused update answered {status!r} with "
            f"{_VERDICT}={headers.get(_VERDICT)!r}, not the stored 599")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
