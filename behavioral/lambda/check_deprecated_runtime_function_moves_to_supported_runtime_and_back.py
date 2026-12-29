"""deprecated-runtime-function-moves-to-supported-runtime-and-back."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deprecated-runtime-function-moves-to-supported-runtime-and-back"
GROUP = "runtime-lifecycle"
SERVICES = ["lambda"]

# Deprecated, with function create and update still open until their own later block dates.
# eol-subject: the check grades how Lambda treats a function on a deprecated runtime
_DEPRECATED = "python3.9"
_SUPPORTED = "python3.13"
_ROLE_PENDING = "The role defined for the function cannot be assumed by Lambda."

_SUM_SOURCE = """\
import os
import sys


def handler(event, context):
    return {
        "interpreter": "%d.%d" % sys.version_info[:2],
        "result": sum(event["values"]),
        "label": os.environ.get("LABEL", ""),
    }
"""

def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 2, interval_s: float = 2.0,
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _delete_function(lam, name: str) -> None:
    """Delete the function and poll until a read reports it gone."""
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(1)
    raise AssertionError(f"function {name} still readable 60 s after its delete")


def _create_with_role_retry(lam, **kwargs) -> dict:
    """CreateFunction, retried only while Lambda cannot yet assume the brand-new role."""
    delay = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            pending = (err["Code"] == "InvalidParameterValueException"
                       and err.get("Message") == _ROLE_PENDING)
            if not pending or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)
    raise AssertionError("unreachable")


def _settled(lam, name: str) -> dict:
    """Poll the configuration until the function is Active and its last update Successful."""
    deadline = time.monotonic() + 120
    last: dict = {}
    while time.monotonic() < deadline:
        last = lam.get_function_configuration(FunctionName=name)
        if last.get("State") == "Failed" or last.get("LastUpdateStatus") == "Failed":
            raise AssertionError(
                f"function reached a failed state: State={last.get('State')!r} "
                f"LastUpdateStatus={last.get('LastUpdateStatus')!r}"
            )
        if last.get("State") == "Active" and last.get("LastUpdateStatus", "Successful") == "Successful":
            return last
        time.sleep(1)
    raise AssertionError(
        f"function not settled in 120 s: State={last.get('State')!r} "
        f"LastUpdateStatus={last.get('LastUpdateStatus')!r}"
    )


def _invoke(lam, name: str, values: list) -> dict:
    resp = lam.invoke(FunctionName=name, Payload=json.dumps({"values": values}).encode())
    body = resp["Payload"].read().decode()
    assert resp["StatusCode"] == 200, f"invoke status {resp['StatusCode']!r}, body {body!r}"
    assert "FunctionError" not in resp, (
        f"invoke reported FunctionError {resp.get('FunctionError')!r}, body {body!r}"
    )
    return json.loads(body)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Before updates are blocked, a deprecated-runtime function moves to a supported runtime
    and back, and each invoke runs on the interpreter the configuration names at that moment.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/runtime-support-policy.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    role_name = ctx.unique_name("sim2real-rtmove-role-")
    fn = ctx.unique_name("sim2real-rtmove-fn-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    ctx.on_cleanup(lambda n=fn: _reap_log_group(logs, f"/aws/lambda/{n}"))

    _create_with_role_retry(
        lam, FunctionName=fn, Runtime=_DEPRECATED, Role=role_arn, Handler="app.handler",
        Code={"ZipFile": _zip(_SUM_SOURCE)}, Timeout=10, MemorySize=128,
        Environment={"Variables": {"LABEL": "kept"}}, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda n=fn: _delete_function(lam, n))
    _settled(lam, fn)

    values = [7, 8, 9]
    before = _invoke(lam, fn, values)
    assert before == {"interpreter": "3.9", "result": 24, "label": "kept"}, (
        f"invoke on {_DEPRECATED} returned {before!r}"
    )

    lam.update_function_configuration(FunctionName=fn, Runtime=_SUPPORTED)
    moved = _settled(lam, fn)
    assert moved["Runtime"] == _SUPPORTED, f"after the move Runtime reads {moved['Runtime']!r}"
    assert moved["Environment"]["Variables"] == {"LABEL": "kept"}, (
        f"the runtime change altered the environment: {moved['Environment']!r}"
    )
    on_supported = _invoke(lam, fn, values)
    assert on_supported == {"interpreter": "3.13", "result": 24, "label": "kept"}, (
        f"invoke after moving to {_SUPPORTED} returned {on_supported!r}"
    )

    lam.update_function_configuration(FunctionName=fn, Runtime=_DEPRECATED)
    back = _settled(lam, fn)
    assert back["Runtime"] == _DEPRECATED, f"after moving back Runtime reads {back['Runtime']!r}"
    reverted = _invoke(lam, fn, values)
    assert reverted == {"interpreter": "3.9", "result": 24, "label": "kept"}, (
        f"invoke after moving back to {_DEPRECATED} returned {reverted!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
