"""url-without-invoke-mode-buffers-the-invoke-result."""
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
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "url-without-invoke-mode-buffers-the-invoke-result"
GROUP = "function-url"
SERVICES = ["lambda"]

# The handler echoes what it was handed and pads the body, so a complete buffered answer has a
# known length that a truncated or streamed one cannot match.
_SOURCE = """\
import json


def handler(event, context):
    http = (event.get("requestContext") or {}).get("http") or {}
    doc = {
        "method": http.get("method"),
        "received": event.get("body"),
        "filler": "b" * 4096,
    }
    return {
        "statusCode": 207,
        "headers": {"content-type": "application/json", "x-handler-mark": "buffered-mark"},
        "body": json.dumps(doc, sort_keys=True),
    }
"""

_PAYLOAD = '{"order":"ord-77","lines":3}'


def _zip_source() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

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
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _make_role(ctx, iam) -> str:
    """An execution role with no permissions: the handler calls nothing."""
    name = ctx.unique_name("sim2real-urlbuf-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create_function(lam, name: str, role_arn: str) -> None:
    """CreateFunction, retrying only while the fresh role is not yet assumable (at most 10 tries)."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _zip_source()}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or "role" not in msg:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("the execution role never became assumable by Lambda")


def _wait_active(lam, name: str) -> None:
    deadline = time.monotonic() + 120
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg["State"] == "Active":
            return
        if cfg["State"] == "Failed" or time.monotonic() > deadline:
            raise AssertionError(f"function never became Active: State={cfg['State']!r}")
        time.sleep(2)


def _tls(verify) -> ssl.SSLContext:
    """The TLS context ``ctx.http_verify`` asks for: default trust, a bundle path, or none."""
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _signed_post(ctx, url: str, body: str) -> dict:
    """One SigV4-signed POST to an AWS_IAM function URL, returning status, headers and raw body."""
    creds = ctx.client("lambda")._request_signer._credentials
    if creds is None:
        raise AssertionError("no credentials available to sign the function URL request")
    req = AWSRequest(method="POST", url=url, data=body.encode(),
                     headers={"content-type": "application/json"})
    SigV4Auth(creds.get_frozen_credentials(), "lambda", ctx.region).add_auth(req)
    raw = urllib.request.Request(url, data=body.encode(), method="POST", headers=dict(req.headers))
    try:
        with urllib.request.urlopen(raw, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return {"status": resp.status, "headers": {k.lower(): v for k, v in resp.headers.items()},
                    "body": resp.read()}
    except urllib.error.HTTPError as err:
        return {"status": err.code, "headers": {k.lower(): v for k, v in err.headers.items()},
                "body": err.read()}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A function URL created without InvokeMode reports BUFFERED and answers with the handler's
    whole result at once (a Content-Length, no chunking), the same result Invoke returns.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_CreateFunctionUrlConfig.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-urlbuf-")

    role_arn = _make_role(ctx, iam)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    _wait_active(lam, fn)

    created = lam.create_function_url_config(FunctionName=fn, AuthType="AWS_IAM")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function_url_config(FunctionName=fn),
                             "ResourceNotFoundException"))
    url = created["FunctionUrl"]
    assert not (p := ctx.published_url_mismatch(url)), p

    stored = lam.get_function_url_config(FunctionName=fn)
    assert stored.get("InvokeMode") == "BUFFERED", (
        f"a URL created without InvokeMode must read back BUFFERED, got {stored.get('InvokeMode')!r}"
    )
    listed = [c for page in lam.get_paginator("list_function_url_configs").paginate(FunctionName=fn)
              for c in page["FunctionUrlConfigs"]]
    assert [c.get("InvokeMode") for c in listed] == ["BUFFERED"], (
        f"ListFunctionUrlConfigs must list the one URL as BUFFERED, got "
        f"{[c.get('InvokeMode') for c in listed]!r}"
    )

    # A new URL can answer 403 until its authorization settles; poll for the handler's own status.
    target = ctx.endpoint_url(url)
    deadline = time.monotonic() + 90
    while True:
        got = _signed_post(ctx, target, _PAYLOAD)
        if got["status"] == 207 or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert got["status"] == 207, (
        f"the signed POST must answer the handler's statusCode 207, got {got['status']} "
        f"{got['body'][:200]!r}"
    )
    assert got["headers"].get("x-handler-mark") == "buffered-mark", (
        f"the handler's own header must be served, got headers {sorted(got['headers'])!r}"
    )
    assert "chunked" not in got["headers"].get("transfer-encoding", "").lower(), (
        f"a buffered answer is not chunked, got transfer-encoding "
        f"{got['headers'].get('transfer-encoding')!r}"
    )
    assert got["headers"].get("content-length") == str(len(got["body"])), (
        f"a buffered answer carries the full length up front: content-length "
        f"{got['headers'].get('content-length')!r}, body {len(got['body'])} bytes"
    )
    served = json.loads(got["body"])
    assert served == {"filler": "b" * 4096, "method": "POST", "received": _PAYLOAD}, (
        f"the URL must serve the handler's whole document, got keys {sorted(served)!r} "
        f"method={served.get('method')!r} received={served.get('received')!r} "
        f"filler={len(served.get('filler') or '')}"
    )

    # The same event through Invoke returns the result object whose body the URL served.
    event = {"requestContext": {"http": {"method": "POST"}}, "body": _PAYLOAD}
    direct = lam.invoke(FunctionName=fn, Payload=json.dumps(event).encode())
    assert "FunctionError" not in direct, f"Invoke reported FunctionError={direct.get('FunctionError')!r}"
    result = json.loads(direct["Payload"].read())
    assert result["statusCode"] == 207, f"Invoke returned statusCode {result.get('statusCode')!r}"
    assert result["body"].encode() == got["body"], (
        f"the URL body ({len(got['body'])} bytes) must equal the Invoke result's body "
        f"({len(result['body'])} bytes)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
