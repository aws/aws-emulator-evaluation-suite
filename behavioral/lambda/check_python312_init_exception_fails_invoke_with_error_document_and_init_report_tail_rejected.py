"""python312-init-exception-fails-invoke-with-error-document-and-init-report-tail-rejected."""
from __future__ import annotations

import base64
import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "python312-init-exception-fails-invoke-with-error-document-and-init-report-tail-rejected"
GROUP = "init-errors"
SERVICES = ["lambda"]

# The module raises while it is imported when INIT_SHOULD_FAIL is "yes", and serves otherwise, so
# one function is first broken and then repaired by a configuration change alone.
_SOURCE = """\
import os

if os.environ.get("INIT_SHOULD_FAIL") == "yes":
    raise RuntimeError("module import refused by configuration")


def handler(event, context):
    return {"served": True}
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_ROLE_PENDING = "The role defined for the function cannot be assumed by Lambda."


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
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


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("startup.py", source)
    return buf.getvalue()


def _execution_role(ctx, iam) -> str:
    """A role Lambda may assume that grants nothing: the handler calls no AWS API."""
    name = ctx.unique_name("sim2real-behav-initerr-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create(lam, **kwargs) -> None:
    """CreateFunction, retried with backoff only while the new role is still propagating."""
    delay = 2.0
    for attempt in range(10):
        try:
            lam.create_function(**kwargs)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err.get("Message") != _ROLE_PENDING or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _invoke(lam, fn: str) -> tuple[dict, dict, str]:
    """(response, decoded payload, decoded log tail) of one synchronous invoke."""
    resp = lam.invoke(FunctionName=fn, Payload=b"{}", LogType="Tail")
    body = json.loads(resp["Payload"].read())
    tail = base64.b64decode(resp.get("LogResult") or b"").decode("utf-8", "replace")
    return resp, body, tail


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An exception raised while a python3.12 module loads fails every invoke with FunctionError
    Unhandled, the exception's type and message, and an INIT_REPORT error line in the log tail;
    the same code serves once the configuration stops it raising.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/python-exceptions.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtime-environment.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_arn = _execution_role(ctx, iam)
    fn = ctx.unique_name("sim2real-behav-initerr-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create(
        lam, FunctionName=fn, Runtime="python3.12", Handler="startup.handler", Role=role_arn,
        Code={"ZipFile": _package(_SOURCE)}, MemorySize=128, Timeout=15,
        Environment={"Variables": {"INIT_SHOULD_FAIL": "yes"}}, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    state = lam.get_function_configuration(FunctionName=fn)["State"]
    assert state == "Active", f"a module that raises on import left the function {state!r}"

    for attempt in (1, 2):
        resp, body, tail = _invoke(lam, fn)
        assert (resp["StatusCode"], resp.get("FunctionError")) == (200, "Unhandled"), (
            f"invoke {attempt}: StatusCode={resp['StatusCode']!r} "
            f"FunctionError={resp.get('FunctionError')!r} body={body!r}"
        )
        got = (body.get("errorType"), body.get("errorMessage"))
        want = ("RuntimeError", "module import refused by configuration")
        assert got == want, f"invoke {attempt}: error document {body!r}"
        assert "served" not in body, f"invoke {attempt}: the handler ran anyway: {body!r}"
        init_errors = re.findall(r"^INIT_REPORT .*Status: error.*$", tail, re.M)
        assert init_errors, f"invoke {attempt}: no INIT_REPORT error line in the tail:\n{tail}"
        assert "[ERROR] RuntimeError: module import refused by configuration" in tail, (
            f"invoke {attempt}: the tail does not show the raised exception:\n{tail}"
        )

    lam.update_function_configuration(
        FunctionName=fn, Environment={"Variables": {"INIT_SHOULD_FAIL": "no"}})
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    resp, body, tail = _invoke(lam, fn)
    assert ("FunctionError" not in resp, body) == (True, {"served": True}), (
        f"after the repair FunctionError={resp.get('FunctionError')!r} body={body!r}"
    )
    assert not re.findall(r"^INIT_REPORT .*Status: error", tail, re.M), (
        f"the repaired function still reports an init error:\n{tail}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
