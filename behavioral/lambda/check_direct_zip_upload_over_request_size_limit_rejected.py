"""direct-zip-upload-over-request-size-limit-rejected."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "direct-zip-upload-over-request-size-limit-rejected"
GROUP = "deployment-packages"
SERVICES = ["lambda"]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_LOGS_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_MIB = 1024 * 1024

_SOURCE = '''def handler(event, context):
    return {"echo": event.get("echo")}
'''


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


def _reap_log_group(logs, name: str, *, reads: int = 6, interval_s: float = 5.0,
                    budget_s: float = 300.0) -> None:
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


def _error(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the refusal ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""),
                exc.response["ResponseMetadata"]["HTTPStatusCode"])
    raise AssertionError(f"expected a refusal, but the call succeeded: {str(result)[:300]}")


def _budget(ctx, want_s: float, floor_s: float = 20.0) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(floor_s, min(want_s, left - 60.0))


def _package(label: str, mib: int) -> bytes:
    """A zip of the handler plus ``mib`` MiB of deterministic bytes that deflate cannot shrink."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("app.py", _SOURCE, compress_type=zipfile.ZIP_DEFLATED)
        zf.writestr("filler.bin", hashlib.shake_256(label.encode()).digest(mib * _MIB),
                    compress_type=zipfile.ZIP_STORED)
    return buf.getvalue()


def _exec_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-zipcap-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(r"arn:aws[a-z-]*:iam::\d{12}:role/" + re.escape(name), arn), (
        f"CreateRole returned an ARN of unexpected shape: {arn!r}"
    )
    iam.attach_role_policy(RoleName=name, PolicyArn=_LOGS_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_LOGS_POLICY), "NoSuchEntity"
    ))
    return arn


def _create_function(lam, **kwargs) -> dict:
    """CreateFunction, retried while a just-created role is not yet assumable by Lambda."""
    delay = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            if attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _wait_active(ctx, lam, name: str) -> dict:
    deadline = time.monotonic() + _budget(ctx, 240.0)
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg.get("State") == "Active":
            return cfg
        if cfg.get("State") == "Failed":
            raise AssertionError(f"function went to Failed: {cfg.get('StateReasonCode')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"function never reached Active; last State {cfg.get('State')!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """A 56 MiB zip sent inline as Code.ZipFile exceeds CreateFunction's request size limit and is
    refused with no function created; the same name with a 45 MiB zip is then accepted.
    """
    lam = ctx.client("lambda", config=Config(read_timeout=600, connect_timeout=60,
                                             retries={"total_max_attempts": 1}))
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    role_arn = _exec_role(ctx, iam)
    fn = ctx.unique_name("sim2real-zipcap-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    common = dict(FunctionName=fn, Runtime="python3.12", Role=role_arn, Handler="app.handler",
                  Timeout=10, Tags={"sim2real": CHECK})

    # Registered before the refused call so a target that wrongly accepts it still cleans up.
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    oversized = _package("oversized", 56)
    code, message, status = _error(
        lambda: _create_function(lam, Code={"ZipFile": oversized}, **common)
    )
    assert (code, status) == ("RequestEntityTooLargeException", 413), (
        f"a 56 MiB inline zip answered {code!r} HTTP {status}: {message!r}"
    )
    head, tail = "Request must be smaller than ", " bytes for the CreateFunction operation"
    assert (message.startswith(head) and message.endswith(tail)
            and message[len(head):-len(tail)].isdigit()), f"refusal message was {message!r}"
    code, message, _ = _error(lambda: lam.get_function(FunctionName=fn))
    assert code == "ResourceNotFoundException", (
        f"after the refusal GetFunction answered {code!r}, expected ResourceNotFoundException"
    )
    shape = r"Function not found: arn:aws[a-z-]*:lambda:[a-z0-9-]+:\d{12}:function:"
    assert (message.startswith("Function not found: arn:")
            and message.endswith(f":function:{fn}")
            and re.fullmatch(shape + re.escape(fn), message)), (
        f"GetFunction not-found message was {message!r}"
    )

    accepted = _package("accepted", 45)
    created = _create_function(lam, Code={"ZipFile": accepted}, **common)
    assert created["ResponseMetadata"]["HTTPStatusCode"] == 201, (
        f"the 45 MiB control answered HTTP {created['ResponseMetadata']['HTTPStatusCode']}"
    )
    _wait_active(ctx, lam, fn)
    cfg = lam.get_function(FunctionName=fn)["Configuration"]
    sha_b64 = base64.b64encode(hashlib.sha256(accepted).digest()).decode()
    assert (cfg["CodeSize"], cfg["CodeSha256"]) == (len(accepted), sha_b64), (
        f"control reports CodeSize {cfg['CodeSize']!r} CodeSha256 {cfg['CodeSha256']!r}; "
        f"uploaded {len(accepted)} bytes hashing to {sha_b64!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
