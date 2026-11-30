"""function-url-cors-allow-method-with-line-break-rejected."""

from __future__ import annotations

import io
import json
import time
import urllib.error
import urllib.request
import zipfile

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-url-cors-allow-method-with-line-break-rejected"
GROUP = "function_url"
SERVICES = ["lambda"]

ORIGIN = "https://shop.example.net"
# Within the 6-character bound, but "." never matches a line terminator, so ".*" cannot
# match the whole value.
BROKEN = "PU\nT"
LEGAL = "PUT"

SOURCE = """\
def handler(event, context):
    return {"statusCode": 200, "body": "methods probe"}
"""


def _bundle(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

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
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _execution_role(ctx, iam) -> str:
    """A role only Lambda may assume, with the managed basic-logging policy."""
    name = ctx.unique_name("sim2real-methods-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
    iam.attach_role_policy(RoleName=name, PolicyArn=policy)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy),
                             "NoSuchEntity"))
    return arn


def _delete_function(lam, name: str) -> None:
    """Delete the function and wait until GetFunction no longer finds it."""
    _teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")()
    for attempt in range(10):
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"function {name} still readable after delete")


def _make_function(ctx, lam, logs, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-methods-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    # A just-created role is refused until IAM propagates it; retry only that refusal.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _bundle(SOURCE)}, MemorySize=128, Timeout=10,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err.get("Message", ""):
                raise
            if attempt == 9:
                raise AssertionError(f"role never became assumable by Lambda: {err!r}") from None
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda: _delete_function(lam, name))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name


def _preflight(ctx, lam, url: str, method: str) -> tuple[int, dict]:
    """A SigV4-signed CORS preflight to the published URL: (status, lower-cased headers)."""
    target = ctx.endpoint_url(url)
    headers = {"Origin": ORIGIN, "Access-Control-Request-Method": method}
    creds = lam._request_signer._credentials
    assert creds is not None, "no credentials available to sign the function URL request"
    signed = AWSRequest(method="OPTIONS", url=target, headers=dict(headers))
    SigV4Auth(creds.get_frozen_credentials(), "lambda", ctx.region).add_auth(signed)
    req = urllib.request.Request(target, method="OPTIONS", headers=dict(signed.headers))
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}


def _cors(method: str) -> dict:
    return {"AllowOrigins": [ORIGIN], "AllowMethods": [method]}


@tags("axis:rejection", "plane:control", "plane:data", "dp:endpoint", "concern:negative-classes",
      "concern:data-plane", "cap:c3")
def run(ctx) -> None:
    """A function URL refuses a Cors.AllowMethods entry the pattern .* cannot match whole (one
    holding a line break) and keeps no URL; the same method without it is stored and served.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_Cors.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    iam = ctx.client("iam")

    fn = _make_function(ctx, lam, logs, _execution_role(ctx, iam))

    code, message = _refusal(lambda: lam.create_function_url_config(
        FunctionName=fn, AuthType="AWS_IAM", Cors=_cors(BROKEN)))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '[{BROKEN}]' at 'cors.allowMethods' failed to "
        "satisfy constraint: Member must satisfy constraint: [Member must have length less "
        "than or equal to 6, Member must have length greater than or equal to 0, Member must "
        "satisfy regular expression pattern: .*, Member must not be null]",
    )
    assert (code, message) == expected, f"AllowMethods {BROKEN!r}: expected {expected!r}, got {(code, message)!r}"
    absent = _refusal(lambda: lam.get_function_url_config(FunctionName=fn))
    assert absent[0] == "ResourceNotFoundException", (
        f"the refused create must leave no URL config, GetFunctionUrlConfig gave {absent!r}"
    )

    created = lam.create_function_url_config(FunctionName=fn, AuthType="AWS_IAM", Cors=_cors(LEGAL))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function_url_config(FunctionName=fn),
                             "ResourceNotFoundException"))
    url = created["FunctionUrl"]
    assert not (bad := ctx.published_url_mismatch(url)), bad
    stored = lam.get_function_url_config(FunctionName=fn)["Cors"].get("AllowMethods")
    assert stored == [LEGAL], f"stored AllowMethods should be [{LEGAL!r}], got {stored!r}"

    status, headers = _preflight(ctx, lam, url, LEGAL)
    assert status == 200, f"preflight for {LEGAL} should be answered 200, got {status!r} {headers!r}"
    assert headers.get("access-control-allow-methods") == LEGAL, (
        f"preflight Allow-Methods should be {LEGAL!r}, got {headers.get('access-control-allow-methods')!r}"
    )

    # The refused value is refused on update too, and the stored method survives it.
    code, message = _refusal(lambda: lam.update_function_url_config(FunctionName=fn, Cors=_cors(BROKEN)))
    assert (code, message) == expected, f"update to {BROKEN!r}: expected {expected!r}, got {(code, message)!r}"
    kept = lam.get_function_url_config(FunctionName=fn)["Cors"].get("AllowMethods")
    assert kept == [LEGAL], f"a refused update must keep AllowMethods [{LEGAL!r}], got {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
