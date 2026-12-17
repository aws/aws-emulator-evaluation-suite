"""stage-variable-update-past-512-characters-refused-function-keeps-the-stored-value."""
from __future__ import annotations

import io
import json
import ssl
import time
import urllib.error
import urllib.request
import zipfile

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stage-variable-update-past-512-characters-refused-function-keeps-the-stored-value"
GROUP = "stage-variables"
SERVICES = ["apigatewayv2"]

#: A stage variable name at the documented 64-character ceiling.
_VAR = "fulfilmentEndpoint_" + "q" * 45
_FIRST = "https://example.com/first/" + "f" * (512 - 26)
_SECOND = "https://example.com/second/" + "s" * (512 - 27)
_TOO_LONG = _FIRST + "x"

#: The function reports the stage variables its invocation event carried.
_SOURCE = """
import json


def handler(event, context):
    return {
        "statusCode": 200,
        "headers": {"content-type": "application/json"},
        "body": json.dumps({"variables": event.get("stageVariables"),
                            "stage": event["requestContext"]["stage"]}),
    }
"""


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; only the named not-found codes mean the resource is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _backend(ctx, name: str) -> str:
    """A function under a role with no permissions of its own; returns the function ARN."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    package = _zip(_SOURCE)
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": package}, Timeout=10,
                Tags={"sim2real": CHECK})["FunctionArn"]
            break
        except ClientError as exc:
            # Lambda cannot assume a role IAM has not finished propagating.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _signed_get(ctx, url: str) -> tuple[int, str]:
    """A SigV4-signed execute-api GET of ``url``: (status, body text)."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    http_req = urllib.request.Request(url, headers=dict(req.headers.items()), method="GET")
    try:
        with urllib.request.urlopen(http_req, timeout=30, context=_ssl(ctx)) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def _ssl(ctx):
    """The TLS context matching ``ctx.http_verify`` (a CA bundle path, or True/False)."""
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _variables_served(ctx, url: str, want: str) -> dict:
    """GET until the function reports ``_VAR`` as ``want``; returns that report.

    A new route, grant or stage setting reaches every gateway node asynchronously.
    """
    seen = []
    for attempt in range(20):
        status, text = _signed_get(ctx, url)
        if status == 200:
            report = json.loads(text)
            if (report.get("variables") or {}).get(_VAR) == want:
                return report
            seen.append((status, sorted((report.get("variables") or {}).items())[:1]))
        else:
            seen.append((status, text[:120]))
        time.sleep(min(2 * (attempt + 1), 8))
    raise AssertionError(f"GET {url} never served the expected variable; last {seen[-3:]!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A stage variable value of 512 characters reaches the integration intact, an update to 513
    characters is refused and the function keeps receiving the stored value, and an update to
    another 512-character value is accepted and served.
    """
    agw = ctx.client("apigatewayv2")
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-behav-stgvar-")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    fn_arn = _backend(ctx, name)

    api = agw.create_api(Name=name, ProtocolType="HTTP", Tags={"sim2real": CHECK})
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))

    lam.add_permission(
        FunctionName=name, StatementId="stage-variable-api", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/*",
    )
    ctx.on_cleanup(_teardown(
        lambda: lam.remove_permission(FunctionName=name, StatementId="stage-variable-api"),
        "ResourceNotFoundException"))

    integration = agw.create_integration(ApiId=api_id, IntegrationType="AWS_PROXY",
                                         IntegrationUri=fn_arn, PayloadFormatVersion="2.0")
    agw.create_route(ApiId=api_id, RouteKey="GET /settings", AuthorizationType="AWS_IAM",
                     Target=f"integrations/{integration['IntegrationId']}")
    agw.create_stage(ApiId=api_id, StageName="live", AutoDeploy=True,
                     StageVariables={_VAR: _FIRST})
    url = ctx.stage_url(api["ApiEndpoint"], "live") + "/settings"

    first = _variables_served(ctx, url, _FIRST)
    assert first == {"variables": {_VAR: _FIRST}, "stage": "live"}, (
        f"the function should receive the 512-character value unaltered, got {first!r}")

    code, message = _error(lambda: agw.update_stage(
        ApiId=api_id, StageName="live", StageVariables={_VAR: _TOO_LONG}))
    assert code == "BadRequestException", f"a 513-character value gave {code!r}: {message!r}"
    expected = f"The stage variable value '{_TOO_LONG}' is too long.  The maximum length is 512."
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"

    stored = agw.get_stage(ApiId=api_id, StageName="live")["StageVariables"]
    assert stored == {_VAR: _FIRST}, f"the refused update changed the stage: {stored!r}"
    status, text = _signed_get(ctx, url)
    assert status == 200, f"the stage stopped serving after a refused update: {status} {text!r}"
    after_refusal = json.loads(text)
    assert after_refusal == {"variables": {_VAR: _FIRST}, "stage": "live"}, (
        f"after the refused update the function should still see the stored value, "
        f"got {after_refusal!r}")

    updated = agw.update_stage(ApiId=api_id, StageName="live", StageVariables={_VAR: _SECOND})
    assert updated["StageVariables"] == {_VAR: _SECOND}, (
        f"the 512-character update was not stored: {updated['StageVariables']!r}")
    second = _variables_served(ctx, url, _SECOND)
    assert second == {"variables": {_VAR: _SECOND}, "stage": "live"}, (
        f"the function should receive the updated value, got {second!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
