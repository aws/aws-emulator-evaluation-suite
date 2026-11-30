"""function-url-rejects-more-than-100-expose-headers."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'function-url-rejects-more-than-100-expose-headers'
GROUP = 'function-url'
SERVICES = ['lambda']

_SOURCE = (
    "def main(event, context):\n"
    "    return {'statusCode': 200, 'body': 'ok'}\n"
)
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_ASSUME_PENDING = "The role defined for the function cannot be assumed by Lambda."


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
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


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _drop_function(lam, name: str) -> None:
    """Delete the function and wait until a read reports it gone, so its role outlives it."""
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for attempt in range(10):
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"function {name} still readable after its delete")


def _create_when_role_ready(lam, **request):
    """CreateFunction, retried only while the new execution role is not yet assumable."""
    for attempt in range(10):
        try:
            return lam.create_function(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or err["Message"] != _ASSUME_PENDING:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 * 2 ** attempt, 15))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A function URL's CORS may expose at most 100 headers: 101 is refused and creates no URL,
    while exactly 100 is stored and read back in full.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_name = ctx.unique_name("sim2real-cors-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-cors-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_when_role_ready(
        lam, FunctionName=fn, Runtime="python3.13", Handler="app.main", Role=role_arn,
        Code={"ZipFile": _archive()}, MemorySize=128, Timeout=10, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: _drop_function(lam, fn))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    names = [f"x-trace-{i:03d}" for i in range(101)]
    origins = ["https://app.example.com"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function_url_config(FunctionName=fn),
                             "ResourceNotFoundException"))
    code, message = _error(lambda: lam.create_function_url_config(
        FunctionName=fn, AuthType="AWS_IAM", Cors={"AllowOrigins": origins, "ExposeHeaders": names},
    ))
    assert (code, message) == (
        "ValidationException",
        f"1 validation error detected: Value '[{', '.join(names)}]' at 'cors.exposeHeaders' "
        "failed to satisfy constraint: Member must have length less than or equal to 100",
    ), (
        f"101 exposed headers were refused with {code!r}: {message[:120]!r}...{message[-80:]!r}"
    )

    missing = _error(lambda: lam.get_function_url_config(FunctionName=fn))
    assert missing == ("ResourceNotFoundException", "The resource you requested does not exist."), (
        f"after the refused create the URL read gave {missing!r}"
    )

    made = lam.create_function_url_config(
        FunctionName=fn, AuthType="AWS_IAM", Cors={"AllowOrigins": origins, "ExposeHeaders": names[:100]},
    )
    assert made["AuthType"] == "AWS_IAM", f"the URL was created with AuthType {made['AuthType']!r}"

    read = lam.get_function_url_config(FunctionName=fn)
    exposed = read["Cors"]["ExposeHeaders"]
    assert len(exposed) == 100, f"GetFunctionUrlConfig returned {len(exposed)} exposed headers"
    assert sorted(exposed) == sorted(names[:100]), (
        f"the stored headers differ from those sent: first stored {sorted(exposed)[:3]!r}"
    )
    assert read["Cors"]["AllowOrigins"] == origins, (
        f"the stored origins are {read['Cors']['AllowOrigins']!r}"
    )
    assert read["FunctionUrl"] == made["FunctionUrl"], "the URL read back is not the one created"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
