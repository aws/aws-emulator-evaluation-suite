"""create-function-log-group-outside-allowed-characters-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-log-group-outside-allowed-characters-rejected"
GROUP = "logging-config"
SERVICES = ["lambda"]

_BASIC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_SOURCE = "def handler(event, context):\n    return {'ok': True}\n"
_PATTERN = r"[\.\-_/#A-Za-z0-9]+"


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
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"the call was accepted, answering {out!r}")


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    return buf.getvalue()


def _create_function(lam, **kwargs) -> dict:
    """CreateFunction, retried while a new role is not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "role" not in err["Message"]:
                raise
            # IAM propagation exposes no condition to poll.
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("the execution role never became assumable by Lambda")


def _plain_role(ctx, iam) -> str:
    """A role Lambda may assume, carrying the managed basic execution policy."""
    name = ctx.unique_name("sim2real-lgpat-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY), "NoSuchEntity"))
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFunction refuses a LoggingConfig.LogGroup holding a character outside [.-_/#A-Za-z0-9]
    and creates no function; the same name without that character is accepted and read back.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    role_arn = _plain_role(ctx, iam)
    base = dict(Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _package(_SOURCE)}, Tags={"sim2real": CHECK})

    good_fn = ctx.unique_name("sim2real-lgpat-ok-")
    good_group = f"/sim2real/custom-logs/{good_fn}"
    ctx.on_cleanup(lambda: _reap_log_group(logs, good_group))
    _create_function(lam, FunctionName=good_fn, LoggingConfig={"LogGroup": good_group}, **base)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=good_fn),
                             "ResourceNotFoundException"))
    cfg = lam.get_function_configuration(FunctionName=good_fn)
    assert cfg["LoggingConfig"]["LogGroup"] == good_group, (
        f"the accepted LogGroup must read back unchanged; got {cfg['LoggingConfig']!r}"
    )

    bad_fn = ctx.unique_name("sim2real-lgpat-bad-")
    bad_group = f"/sim2real/custom-logs/{bad_fn}:app"
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=bad_fn),
                             "ResourceNotFoundException"))
    got = _refusal(lambda: lam.create_function(
        FunctionName=bad_fn, LoggingConfig={"LogGroup": bad_group}, **base))
    assert got == ("ValidationException", (
        f"1 validation error detected: Value '{bad_group}' at 'loggingConfig.logGroup' failed to "
        f"satisfy constraint: Member must satisfy regular expression pattern: {_PATTERN}"
    )), f"a LogGroup containing ':' answered {got!r}"

    absent = _refusal(lambda: lam.get_function(FunctionName=bad_fn))
    assert absent == ("ResourceNotFoundException", (
        f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{bad_fn}"
    )), f"the refused create must leave no function; GetFunction answered {absent!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
