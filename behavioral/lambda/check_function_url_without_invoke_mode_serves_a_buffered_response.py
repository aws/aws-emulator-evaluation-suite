"""function-url-without-invoke-mode-serves-a-buffered-response."""
from __future__ import annotations

import io
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-url-without-invoke-mode-serves-a-buffered-response"
GROUP = "function-url"
SERVICES = ["lambda"]

_SOURCE = """\
def handler(event, context):
    query = event.get("rawQueryString", "")
    method = event["requestContext"]["http"]["method"]
    lines = ["buffered-reply", method, query, str(len(query))]
    return {
        "statusCode": 203,
        "headers": {"content-type": "text/plain", "x-echo-query": query},
        "body": "\\n".join(lines),
    }
"""


def _zip(source: str) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("app.py", source)
    return out.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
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


def _execution_role(ctx, iam, fn: str) -> str:
    """A role Lambda can assume, allowed to write only this function's own log group."""
    name = ctx.unique_name("sim2real-urlbuf-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    group = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}"
    logs_policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": [group, f"{group}:*"]}]}
    iam.put_role_policy(RoleName=name, PolicyName="own-log-group",
                        PolicyDocument=json.dumps(logs_policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="own-log-group"), "NoSuchEntity"))
    return arn


def _create_function(ctx, lam, fn: str, role_arn: str) -> None:
    """CreateFunction, waiting out only the fresh role not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.12", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _zip(_SOURCE)}, Timeout=15, MemorySize=128,
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + 120
    while True:
        state = lam.get_function_configuration(FunctionName=fn)["State"]
        if state == "Active":
            return
        assert state == "Pending", f"function {fn} reached State={state!r}, expected Active"
        if time.monotonic() > deadline:
            raise AssertionError(f"function {fn} still Pending after 120s")
        time.sleep(2)


def _signed_get(ctx, url: str) -> tuple[int, dict, bytes]:
    """A SigV4-signed GET to ``url``: (status, lower-cased headers, body)."""
    frozen = ctx.client("lambda")._request_signer._credentials.get_frozen_credentials()
    request = AWSRequest(method="GET", url=url, headers={})
    SigV4Auth(frozen, "lambda", ctx.region).add_auth(request)
    req = urllib.request.Request(url, method="GET", headers=dict(request.headers))
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A function URL created without InvokeMode reads back as BUFFERED and answers a signed GET with
    the handler's whole response at once: its status, headers and a Content-Length body.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_CreateFunctionUrlConfig.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/urls-invocation.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-urlbuf-")
    role_arn = _execution_role(ctx, ctx.client("iam"), fn)

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(ctx, lam, fn, role_arn)

    created = lam.create_function_url_config(FunctionName=fn, AuthType="AWS_IAM")
    published = urllib.parse.urlsplit(created["FunctionUrl"])
    labels = (published.hostname or "").split(".")
    assert re.fullmatch(r"[a-z0-9]+", labels[0]) and labels[1:3] == ["lambda-url", ctx.region] and (
        published.path == "/"), (
        "CreateFunctionUrlConfig must publish <url-id>.lambda-url.<region>.<domain>/, got host "
        f"labels {labels[1:3]!r} after a {len(labels[0])}-char id and path {published.path!r}")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function_url_config(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.add_permission(FunctionName=fn, StatementId="same-account-url-invoke",
                       Action="lambda:InvokeFunctionUrl", Principal=ctx.account,
                       FunctionUrlAuthType="AWS_IAM")

    config = lam.get_function_url_config(FunctionName=fn)
    assert config.get("InvokeMode") == "BUFFERED", (
        f"a URL created without InvokeMode must read back as BUFFERED, got "
        f"{config.get('InvokeMode')!r}")
    assert config["FunctionUrl"] == created["FunctionUrl"], (
        "GetFunctionUrlConfig returned a different URL than CreateFunctionUrlConfig published")

    query = f"token={ctx.unique_name('q')}"
    base = ctx.endpoint_url(created["FunctionUrl"])
    target = f"{base.rstrip('/')}/?{query}"
    deadline = time.monotonic() + 120
    while True:
        status, headers, body = _signed_get(ctx, target)
        # A new URL and its permission take a moment to be served; 403 is that window.
        if status != 403 or time.monotonic() > deadline:
            break
        time.sleep(2)

    expected = "\n".join(["buffered-reply", "GET", query, str(len(query))]).encode()
    assert status == 203, (
        f"the signed GET must carry the handler's statusCode 203, got {status}: {body[:300]!r}")
    assert body == expected, f"the body must be the handler's whole body {expected!r}, got {body!r}"
    assert headers.get("x-echo-query") == query, (
        f"the handler's x-echo-query header must reach the caller as {query!r}, got "
        f"{headers.get('x-echo-query')!r}")
    assert headers.get("content-type") == "text/plain", (
        f"content-type must be the handler's text/plain, got {headers.get('content-type')!r}")
    assert headers.get("content-length") == str(len(expected)), (
        f"a buffered reply carries Content-Length {len(expected)}, got "
        f"{headers.get('content-length')!r} (transfer-encoding "
        f"{headers.get('transfer-encoding')!r})")
    assert "transfer-encoding" not in headers, (
        f"a buffered reply is not chunked, got transfer-encoding {headers['transfer-encoding']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
