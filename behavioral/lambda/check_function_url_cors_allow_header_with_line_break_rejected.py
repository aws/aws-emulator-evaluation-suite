"""function-url-cors-allow-header-with-line-break-rejected."""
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

CHECK = "function-url-cors-allow-header-with-line-break-rejected"
GROUP = "function-url-cors"
SERVICES = ["lambda"]

_CODE = """\
def respond(event, context):
    return {"statusCode": 200, "body": "served"}
"""

_TRUST_DOC = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)

_ORIGIN = "https://portal.example.com"


def _artifact() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("web.py", _CODE)
    return out.getvalue()


def _guarded(remove, *absent_codes: str):
    """Cleanup for ``remove``: the named not-found codes mean done, any other error propagates."""

    def runner() -> None:
        try:
            remove()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return runner


def _clear_log_group(logs, group: str, budget_s: float = 60.0) -> None:
    """Delete ``group`` until three consecutive reads miss it; raise if it is still returning."""
    end = time.monotonic() + budget_s
    misses = 0
    while misses < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in groups):
            misses = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            misses += 1
        if misses < 3:
            if time.monotonic() > end:
                raise AssertionError(f"{group!r} reappeared throughout {budget_s}s of deletes")
            time.sleep(2.0)


def _rejection(call) -> tuple:
    """``(code, message)`` of the error ``call`` raises; raises itself if the call succeeds."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call should have been refused; it returned {result!r}")


def _make_function(ctx, lam) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-ucors-")
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST_DOC,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-ucors-")
    logs = ctx.client("logs")
    ctx.on_cleanup(lambda: _clear_log_group(logs, f"/aws/lambda/{fn}"))
    # The new role propagates to Lambda after a short delay; until then the create is refused.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Role=arn, Runtime="python3.13", Handler="web.respond",
                Code={"ZipFile": _artifact()}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if attempt == 9 or "cannot be assumed" not in exc.response["Error"].get("Message", ""):
                raise
            time.sleep(min(2.0 ** attempt, 10.0))
    ctx.on_cleanup(
        _guarded(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return fn


def _preflight(ctx, url: str, header: str) -> tuple:
    request = urllib.request.Request(
        url,
        method="OPTIONS",
        headers={
            "Origin": _ORIGIN,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": header,
        },
    )
    verify = ctx.http_verify
    context = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    try:
        with urllib.request.urlopen(request, timeout=20, context=context) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A function URL's CORS AllowHeaders entry must match `.*`, so one holding a line break is
    refused and no URL exists; the legal neighbour is stored and answered on a preflight.
    """
    lam = ctx.client("lambda")
    fn = _make_function(ctx, lam)

    broken = ["x-trace-id", "x-line\nbreak"]
    code, message = _rejection(
        lambda: lam.create_function_url_config(
            FunctionName=fn, AuthType="AWS_IAM",
            Cors={"AllowOrigins": [_ORIGIN], "AllowMethods": ["POST"], "AllowHeaders": broken},
        )
    )
    ctx.on_cleanup(
        _guarded(lambda: lam.delete_function_url_config(FunctionName=fn),
                 "ResourceNotFoundException")
    )
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value '[x-trace-id, x-line\nbreak]' at 'cors.allowHeaders' "
        "failed to satisfy constraint: Member must satisfy constraint: [Member must have length "
        "less than or equal to 1024, Member must have length greater than or equal to 0, Member "
        "must satisfy regular expression pattern: .*, Member must not be null]",
    ), f"an AllowHeaders entry with a line break was refused with {code!r}: {message!r}"
    absent = _rejection(lambda: lam.get_function_url_config(FunctionName=fn))
    assert absent == ("ResourceNotFoundException", "The resource you requested does not exist."), (
        f"after the refusal the function's URL config answered {absent!r}"
    )

    legal = ["x-trace-id", "x-line-break"]
    made = lam.create_function_url_config(
        FunctionName=fn, AuthType="AWS_IAM",
        Cors={"AllowOrigins": [_ORIGIN], "AllowMethods": ["POST"], "AllowHeaders": legal},
    )
    stored = lam.get_function_url_config(FunctionName=fn)
    assert stored["Cors"]["AllowHeaders"] == legal, (
        f"AllowHeaders read back as {stored['Cors'].get('AllowHeaders')!r}, expected {legal!r}"
    )
    assert stored["AuthType"] == "AWS_IAM", f"AuthType read back as {stored['AuthType']!r}"

    url = ctx.endpoint_url(made["FunctionUrl"])
    status, headers = _preflight(ctx, url, "x-line-break")
    assert status == 200, f"the CORS preflight answered {status}: {headers!r}"
    assert headers.get("access-control-allow-origin") == _ORIGIN, (
        f"preflight allowed origin {headers.get('access-control-allow-origin')!r}"
    )
    allowed = {h.strip() for h in headers.get("access-control-allow-headers", "").split(",")}
    assert "x-line-break" in allowed, (
        f"preflight allowed headers {sorted(allowed)!r}, expected x-line-break among them"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
