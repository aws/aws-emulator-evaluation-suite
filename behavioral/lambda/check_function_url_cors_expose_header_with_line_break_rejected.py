"""function-url-cors-expose-header-with-line-break-rejected."""
from __future__ import annotations

import http.client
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

CHECK = "function-url-cors-expose-header-with-line-break-rejected"
GROUP = "function-url"
SERVICES = ["lambda"]

RUNTIME = "python3.13"
ORIGIN = "https://www.example.com"
EXPOSED = "X-Release-Marker"
# A line break is outside what the header pattern's "." admits.
BROKEN = "X-Release-Marker\nX-Other"

HANDLER = (
    "def handler(event, context):\n"
    "    return {\n"
    "        'statusCode': 200,\n"
    f"        'headers': {{'{EXPOSED}': 'release-seven', 'Content-Type': 'text/plain'}},\n"
    "        'body': 'served by the function',\n"
    "    }\n"
)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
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
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-behav-urlexp-")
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


def _create_function(lam, **kwargs) -> None:
    """CreateFunction, retried while the new role is not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            lam.create_function(**kwargs)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))


def _wait_active(lam, name: str) -> None:
    deadline = time.monotonic() + 120
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg["State"] == "Active":
            return
        assert cfg["State"] != "Failed", f"function {name} failed to activate: {cfg.get('StateReason')!r}"
        assert time.monotonic() < deadline, f"function {name} still {cfg['State']!r} after 120 s"
        time.sleep(2)


def _ssl_context(ctx) -> ssl.SSLContext:
    verify = ctx.http_verify
    if verify is False:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    if isinstance(verify, str) and verify:
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _signed_get(ctx, url: str, headers: dict) -> dict:
    """One SigV4-signed GET of the published function URL; 4xx and 5xx are returned, not raised."""
    target, route = ctx.endpoint_route(url)
    frozen = ctx.client("lambda")._request_signer._credentials.get_frozen_credentials()
    request = AWSRequest(method="GET", url=target, headers=dict(headers))
    SigV4Auth(frozen, "lambda", ctx.region).add_auth(request)
    req = urllib.request.Request(target, method="GET",
                                 headers={**dict(request.headers.items()), **route})
    try:
        resp = urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx))
    except urllib.error.HTTPError as exc:
        resp = exc
    with resp:
        try:
            body = resp.read()
        except http.client.IncompleteRead as exc:
            body = exc.partial
        return {"status": resp.status if hasattr(resp, "status") else resp.code,
                "headers": {k.lower(): v for k, v in resp.headers.items()}, "body": body}


def _served(ctx, url: str, headers: dict) -> dict:
    """GET until the URL stops answering 403, which a new URL's authorization may do at first."""
    for attempt in range(10):
        obs = _signed_get(ctx, url, headers)
        if obs["status"] != 403:
            return obs
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"the function URL kept answering 403: {obs['body'][:300]!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateFunctionUrlConfig refuses a CORS ExposeHeaders entry holding a line break and creates no URL,
    while a plain header name is accepted and returned in Access-Control-Expose-Headers to the origin.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-behav-urlexp-")

    role_arn = _role(ctx, iam)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(
        lam, FunctionName=fn, Runtime=RUNTIME, Role=role_arn, Handler="index.handler",
        Code={"ZipFile": _zip(HANDLER)}, Timeout=10, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    _wait_active(lam, fn)

    code, msg = _refusal(lambda: lam.create_function_url_config(
        FunctionName=fn, AuthType="AWS_IAM",
        Cors={"AllowOrigins": [ORIGIN], "ExposeHeaders": [BROKEN]}))
    expected = (
        f"1 validation error detected: Value '[{BROKEN}]' at 'cors.exposeHeaders' failed to satisfy "
        "constraint: Member must satisfy constraint: [Member must have length less than or equal "
        "to 1024, Member must have length greater than or equal to 0, Member must satisfy regular "
        "expression pattern: .*, Member must not be null]"
    )
    assert (code, msg) == ("ValidationException", expected), (
        f"an ExposeHeaders entry with a line break answered {code!r} {msg!r}"
    )
    code, msg = _refusal(lambda: lam.get_function_url_config(FunctionName=fn))
    assert (code, msg) == ("ResourceNotFoundException", "The resource you requested does not exist."), (
        f"after the refused create, GetFunctionUrlConfig answered {code!r} {msg!r}"
    )

    cfg = lam.create_function_url_config(
        FunctionName=fn, AuthType="AWS_IAM",
        Cors={"AllowOrigins": [ORIGIN], "ExposeHeaders": [EXPOSED]})
    ctx.on_cleanup(_teardown(lambda: lam.delete_function_url_config(FunctionName=fn),
                             "ResourceNotFoundException"))
    stored = lam.get_function_url_config(FunctionName=fn)["Cors"]
    assert stored.get("ExposeHeaders") == [EXPOSED.lower()], (
        f"GetFunctionUrlConfig holds ExposeHeaders {stored.get('ExposeHeaders')!r}"
    )

    obs = _served(ctx, cfg["FunctionUrl"], {"Origin": ORIGIN})
    assert obs["status"] == 200, f"the signed GET answered {obs['status']!r}: {obs['body'][:300]!r}"
    assert obs["body"] == b"served by the function", f"the URL served {obs['body'][:200]!r}"
    assert obs["headers"].get("access-control-allow-origin") == ORIGIN, (
        f"Access-Control-Allow-Origin was {obs['headers'].get('access-control-allow-origin')!r}"
    )
    assert obs["headers"].get("access-control-expose-headers") == EXPOSED.lower(), (
        f"Access-Control-Expose-Headers was {obs['headers'].get('access-control-expose-headers')!r}"
    )
    assert obs["headers"].get(EXPOSED.lower()) == "release-seven", (
        f"the function's own {EXPOSED} header arrived as {obs['headers'].get(EXPOSED.lower())!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
