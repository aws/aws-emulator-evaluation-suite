"""url-nodejs-thrown-error-answers-502-without-handler-headers."""

from __future__ import annotations

import http.client
import io
import json
import re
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

CHECK = "url-nodejs-thrown-error-answers-502-without-handler-headers"
GROUP = "function_url"
SERVICES = ["lambda"]

RUNTIME = "nodejs22.x"
MARK_HEADER = "x-handler-mark"

# GET answers normally; POST throws an Error whose message carries the request body.
SOURCE = """
exports.handler = async (event) => {
  const method = event.requestContext && event.requestContext.http
    ? event.requestContext.http.method : "INVOKE";
  if (method === "POST" || method === "INVOKE") {
    throw new Error("thrown-for-" + (event.body || "none"));
  }
  return {
    statusCode: 200,
    headers: {"content-type": "text/plain", "x-handler-mark": "served"},
    body: "served-" + method,
  };
};
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _partition(ctx) -> str:
    """The partition of the caller's own ARN."""
    return ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.js", SOURCE)
    return buf.getvalue()


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return time.monotonic() + max(5.0, min(cap, left - 60.0))


def _execution_role(ctx, iam, log_group_arn: str) -> str:
    """A role Lambda may assume that writes only to the check's own log group and cannot create one."""
    name = ctx.unique_name("sim2real-behav-urlthrow-")
    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    })
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    writes = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                       "Resource": f"{log_group_arn}:*"}],
    })
    iam.put_role_policy(RoleName=name, PolicyName="own-log-group-writes", PolicyDocument=writes)
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="own-log-group-writes"),
        "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), arn
    return arn


def _create_function(ctx, lam, name: str, role_arn: str) -> None:
    """CreateFunction, retrying only the refusal of a role Lambda cannot assume yet."""
    deadline = _deadline(ctx, 120.0)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime=RUNTIME, Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _package()}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidParameterValueException"
                    or "cannot be assumed by Lambda" not in err.get("Message", "")
                    or time.monotonic() > deadline):
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))
    raise AssertionError("the new execution role never became assumable by Lambda")


def _wait_active(ctx, lam, name: str) -> None:
    deadline = _deadline(ctx, 180.0)
    last = None
    while time.monotonic() < deadline:
        last = lam.get_function_configuration(FunctionName=name)
        if last.get("State") == "Failed":
            raise AssertionError(f"function reached State=Failed: {last.get('StateReason')!r}")
        if last.get("State") == "Active" and last.get("LastUpdateStatus") in (None, "Successful"):
            return
        time.sleep(1.0)
    raise AssertionError(f"function never became Active; last State={last and last.get('State')!r}")


def _send(ctx, url: str, method: str, body: bytes | None) -> dict:
    """One SigV4-signed request to the function URL; returns status, headers and body."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    target, route = ctx.endpoint_route(url)
    headers = {"content-type": "text/plain"} if body is not None else {}
    signed = AWSRequest(method=method, url=target, data=body, headers=headers)
    SigV4Auth(creds, "lambda", ctx.region).add_auth(signed)
    req = urllib.request.Request(target, data=body, method=method,
                                 headers={**dict(signed.headers.items()), **route})
    try:
        resp = urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx.http_verify))
    except urllib.error.HTTPError as exc:
        resp = exc
    except (OSError, http.client.HTTPException):
        return {"status": None, "headers": {}, "body": b""}
    with resp:
        return {"status": resp.status,
                "headers": {k.lower(): v for k, v in resp.headers.items()},
                "body": resp.read()}


def _served(ctx, url: str, method: str, body: bytes | None) -> dict:
    """Send until the URL authorizer admits the caller (the grants propagate)."""
    deadline = _deadline(ctx, 120.0)
    while True:
        got = _send(ctx, url, method, body)
        denied = got["status"] == 403 and (
            got["headers"].get("x-amzn-errortype") == "AccessDeniedException")
        if got["status"] is not None and not denied:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"the function URL never served the request; last {got!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """An Error thrown by a Node.js handler reaches a function URL caller as 502 with a fixed body,
    carrying neither the error's message nor the handler's own headers; the next request is served.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/urls-invocation.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-behav-urlthrow-")
    group = f"/aws/lambda/{fn}"
    # The group exists before the function and the role cannot create it, so a log flush that
    # lands after the function's delete cannot bring the group back.
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _reap_log_group(logs, g))
    group_arn = f"arn:{_partition(ctx)}:logs:{ctx.region}:{ctx.account}:log-group:{group}"
    role_arn = _execution_role(ctx, ctx.client("iam"), group_arn)

    _create_function(ctx, lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda n=fn: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    _wait_active(ctx, lam, fn)

    url = lam.create_function_url_config(FunctionName=fn, AuthType="AWS_IAM")["FunctionUrl"]
    ctx.on_cleanup(_teardown(lambda n=fn: lam.delete_function_url_config(FunctionName=n),
                             "ResourceNotFoundException"))
    mismatch = ctx.published_url_mismatch(url)
    assert not mismatch, f"published function URL is unusable: {mismatch}"
    lam.add_permission(FunctionName=fn, StatementId="url-own-account",
                       Action="lambda:InvokeFunctionUrl", Principal=ctx.account,
                       FunctionUrlAuthType="AWS_IAM")
    lam.add_permission(FunctionName=fn, StatementId="invoke-own-account",
                       Action="lambda:InvokeFunction", Principal=ctx.account,
                       InvokedViaFunctionUrl=True)

    before = _served(ctx, url, "GET", None)
    assert (before["status"], before["body"]) == (200, b"served-GET"), (
        f"positive control: expected 200 'served-GET', got {before!r}")
    assert before["headers"].get(MARK_HEADER) == "served", (
        f"the handler's own header was not passed through: {before['headers']!r}")

    thrown = _served(ctx, url, "POST", b"payload-7")
    assert thrown["status"] == 502, f"a thrown Error must answer 502, got {thrown!r}"
    assert thrown["body"] == b"Internal Server Error", (
        f"502 body must be exactly 'Internal Server Error', got {thrown['body']!r}")
    assert MARK_HEADER not in thrown["headers"], (
        f"the 502 must not carry the handler's header: {thrown['headers']!r}")
    assert thrown["headers"].get("content-type") == "application/json", (
        f"502 content-type: expected 'application/json', got headers {thrown['headers']!r}")
    assert "x-amzn-errortype" not in thrown["headers"], (
        f"a function error is not an API error; no x-amzn-ErrorType expected: {thrown['headers']!r}")
    request_id = thrown["headers"].get("x-amzn-requestid", "")
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                        request_id), f"502 must carry a UUID x-amzn-RequestId, got {request_id!r}"
    leaked = [k for k, v in thrown["headers"].items() if "thrown-for-" in v]
    assert not leaked, f"the error message leaked into headers {leaked!r}"

    after = _served(ctx, url, "GET", None)
    assert (after["status"], after["body"]) == (200, b"served-GET"), (
        f"after the throw, a GET must be served again with 200, got {after!r}")

    invoked = lam.invoke(FunctionName=fn, Payload=json.dumps({"body": "payload-7"}).encode())
    assert invoked.get("FunctionError") == "Unhandled", (
        f"Invoke must report FunctionError='Unhandled', got {invoked.get('FunctionError')!r}")
    err = json.loads(invoked["Payload"].read())
    assert (err.get("errorType"), err.get("errorMessage")) == ("Error", "thrown-for-payload-7"), (
        f"Invoke payload must carry the thrown Error, got {err!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
