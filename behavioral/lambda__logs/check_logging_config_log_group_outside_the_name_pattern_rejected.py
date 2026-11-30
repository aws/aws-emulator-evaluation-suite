"""logging-config-log-group-outside-the-name-pattern-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "logging-config-log-group-outside-the-name-pattern-rejected"
GROUP = "logs"
SERVICES = ["lambda", "logs"]

_HANDLER = '''
def handler(event, context):
    print("routed " + event["mark"])
    return {"ok": True}
'''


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent.

    Raises if it is still coming back when ``budget_s`` runs out.
    """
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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the update to be refused, but it returned {result!r}")


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("route.py", _HANDLER)
    return buf.getvalue()


def _drop_role(iam, role: str, policy: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _make_function(lam, name: str, role_arn: str, log_group: str) -> None:
    """CreateFunction logging to ``log_group``, retried (bounded) while the new role propagates."""
    pause = 2.0
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="route.handler",
                Code={"ZipFile": _package()}, Timeout=15, MemorySize=128,
                LoggingConfig={"LogFormat": "Text", "LogGroup": log_group},
                Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)


def _settled(lam, name: str) -> dict:
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    return lam.get_function_configuration(FunctionName=name)


def _arrives(logs, group: str, mark: str, budget_s: float = 120.0) -> None:
    """Poll ``group`` until the line carrying ``mark`` is there; raise if it never comes."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            hits = logs.filter_log_events(
                logGroupName=group, filterPattern=f'"{mark}"'
            )["events"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            hits = []
        if hits:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the line for mark {mark!r} never reached its log group in {budget_s}s")
        time.sleep(3)


def _invoke(lam, name: str, mark: str) -> None:
    resp = lam.invoke(FunctionName=name, Payload=json.dumps({"mark": mark}))
    assert "FunctionError" not in resp, f"invocation failed: {resp['Payload'].read()!r}"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A LoggingConfig naming a log group with a character outside [.-_/#A-Za-z0-9] is refused,
    the function keeps its log group and its next lines still arrive there, while a legal
    neighbouring name is accepted and redirects the following invocation's lines to it.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-lgname-")
    current = ctx.unique_name("/sim2real-xsvc/lgname-")
    neighbour = f"{current}-next"
    illegal = f"{current}!next"

    role = ctx.unique_name("sim2real-xsvc-lgname-")
    policy = "own-groups"
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role, policy))
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": [
                f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{current}:*",
                f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{neighbour}:*",
            ],
        }],
    }))

    for group in (current, neighbour):
        logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
        ctx.on_cleanup(lambda g=group: _reap_log_group(logs, g))

    _make_function(lam, name, role_arn, current)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    first = ctx.unique_name("before-")
    _invoke(lam, name, first)
    _arrives(logs, current, first)

    got = _refusal(lambda: lam.update_function_configuration(
        FunctionName=name, LoggingConfig={"LogFormat": "Text", "LogGroup": illegal}
    ))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{illegal}' at 'loggingConfig.logGroup' failed to "
        "satisfy constraint: Member must satisfy regular expression pattern: "
        "[\\.\\-_/#A-Za-z0-9]+",
    ), f"a log group name with '!' was answered {got!r}"

    kept = _settled(lam, name)["LoggingConfig"]
    assert kept.get("LogGroup") == current, (
        f"after the refusal the function logs to {kept.get('LogGroup')!r}, expected {current!r}"
    )
    second = ctx.unique_name("refused-")
    _invoke(lam, name, second)
    _arrives(logs, current, second)

    lam.update_function_configuration(
        FunctionName=name, LoggingConfig={"LogFormat": "Text", "LogGroup": neighbour}
    )
    moved = _settled(lam, name)["LoggingConfig"]
    assert moved.get("LogGroup") == neighbour, (
        f"the legal neighbour was stored as {moved.get('LogGroup')!r}, expected {neighbour!r}"
    )
    third = ctx.unique_name("after-")
    _invoke(lam, name, third)
    _arrives(logs, neighbour, third)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
