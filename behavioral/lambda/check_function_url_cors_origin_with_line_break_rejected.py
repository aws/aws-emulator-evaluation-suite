"""function-url-cors-origin-with-line-break-rejected."""

from __future__ import annotations

import io
import json
import ssl
import time
import urllib.error
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-url-cors-origin-with-line-break-rejected"
GROUP = "validation"
SERVICES = ["lambda"]

GOOD_ORIGIN = "https://app.example.com"
# Two origins joined by a newline: one string that the member's single-line pattern cannot match.
SPLIT_ORIGIN = "https://app.example.com\nhttps://admin.example.com"


def _archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("web.py", "def handler(event, context):\n    return {'statusCode': 200}\n")
    return buf.getvalue()


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _absorb(undo, *codes):
    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return go


def _sweep_log_group(logs, group: str) -> None:
    """Delete ``group`` until three reads in a row miss it; raise if it keeps reappearing."""
    deadline = time.monotonic() + 25
    misses = 0
    while misses < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in groups):
            misses = 0
            _absorb(lambda: logs.delete_log_group(logGroupName=group),
                    "ResourceNotFoundException")()
        else:
            misses += 1
        if misses < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {group} still present after 25s")
            time.sleep(2)


def _role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-urlcors-role-")
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_absorb(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _retire(lam, name: str) -> None:
    """Delete the function (its URL goes with it) and wait for a read to miss it."""
    _absorb(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")()
    for attempt in range(10):
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"function {name} still readable after its delete")


def _make_function(lam, **kw):
    """CreateFunction, retried only while IAM has not made the new role assumable."""
    for attempt in range(10):
        try:
            return lam.create_function(**kw)
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] == "InvalidParameterValueException"
                    and "cannot be assumed" in err.get("Message", "") and attempt < 9):
                time.sleep(min(2 ** attempt, 12))
                continue
            raise
    raise AssertionError("unreachable")


def _preflight(ctx, url: str):
    """(status, lower-cased headers) of a CORS preflight sent to ``url``, polled until served."""
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    req = urllib.request.Request(url, method="OPTIONS", headers={
        "Origin": GOOD_ORIGIN, "Access-Control-Request-Method": "GET"})
    last = None
    for attempt in range(10):
        try:
            with urllib.request.urlopen(req, timeout=15, context=tls) as resp:
                return resp.status, {k.lower(): v for k, v in resp.headers.items()}
        except urllib.error.HTTPError as exc:
            # A URL that DNS or the edge does not serve yet answers 404/403 for a short while.
            last = (exc.code, {k.lower(): v for k, v in exc.headers.items()})
        except urllib.error.URLError as exc:
            last = (None, {"error": str(exc.reason)})
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"the function URL never answered the preflight: last {last!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:endpoint", "plane:control",
      "plane:data")
def run(ctx) -> None:
    """CreateFunctionUrlConfig refuses a CORS origin holding a line break and creates no URL; the
    single-line origin is accepted, read back, and answered on the URL's CORS preflight.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role_arn = _role(ctx)
    fn = ctx.unique_name("sim2real-urlcors-fn-")
    ctx.on_cleanup(lambda: _sweep_log_group(logs, f"/aws/lambda/{fn}"))
    ctx.on_cleanup(lambda: _retire(lam, fn))
    _make_function(lam, FunctionName=fn, Runtime="python3.13", Role=role_arn,
                   Handler="web.handler", Code={"ZipFile": _archive()},
                   Tags={"sim2real": CHECK})
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    got = _refusal(lambda: lam.create_function_url_config(
        FunctionName=fn, AuthType="AWS_IAM", Cors={"AllowOrigins": [SPLIT_ORIGIN]}))
    want = ("ValidationException",
            f"1 validation error detected: Value '[{SPLIT_ORIGIN}]' at 'cors.allowOrigins' "
            "failed to satisfy constraint: Member must satisfy constraint: [Member must have "
            "length less than or equal to 253, Member must have length greater than or equal "
            "to 1, Member must satisfy regular expression pattern: .*, Member must not be null]")
    assert got == want, f"origin with a line break: expected {want!r}, got {got!r}"

    missing = _refusal(lambda: lam.get_function_url_config(FunctionName=fn))
    want_missing = ("ResourceNotFoundException", "The resource you requested does not exist.")
    assert missing == want_missing, (
        f"the refused config must leave no URL: expected {want_missing!r}, got {missing!r}")

    made = lam.create_function_url_config(
        FunctionName=fn, AuthType="AWS_IAM",
        Cors={"AllowOrigins": [GOOD_ORIGIN], "AllowMethods": ["GET"], "MaxAge": 60})
    ctx.on_cleanup(_absorb(lambda: lam.delete_function_url_config(FunctionName=fn),
                           "ResourceNotFoundException"))
    read = lam.get_function_url_config(FunctionName=fn)
    assert read["FunctionUrl"] == made["FunctionUrl"], "the URL read back differs from the created one"
    assert read["Cors"]["AllowOrigins"] == [GOOD_ORIGIN], (
        f"AllowOrigins read back as {read['Cors'].get('AllowOrigins')!r}")

    status, headers = _preflight(ctx, ctx.endpoint_url(made["FunctionUrl"]))
    assert status == 200, f"preflight status {status!r}, headers {headers!r}"
    assert headers.get("access-control-allow-origin") == GOOD_ORIGIN, (
        f"preflight Allow-Origin {headers.get('access-control-allow-origin')!r}, "
        f"expected {GOOD_ORIGIN!r}")
    assert headers.get("access-control-allow-methods") == "GET", (
        f"preflight Allow-Methods {headers.get('access-control-allow-methods')!r}, expected 'GET'")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
