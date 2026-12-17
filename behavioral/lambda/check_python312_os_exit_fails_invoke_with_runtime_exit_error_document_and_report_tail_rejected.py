"""python312-os-exit-fails-invoke-with-runtime-exit-error-document-and-report-tail-rejected."""
from __future__ import annotations

import base64
import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "python312-os-exit-fails-invoke-with-runtime-exit-error-document-and-report-tail-rejected"
GROUP = "runtime-exit"
SERVICES = ["lambda"]

# The handler ends its own process with the exit status the event names, and returns normally for
# an event that names none, so the refused and the served invoke differ only in the payload.
_SOURCE = """\
import os

CALLS = 0


def handler(event, context):
    global CALLS
    CALLS += 1
    if "exit_status" in event:
        os._exit(int(event["exit_status"]))
    return {"served": True, "calls": CALLS}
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
        zf.writestr("leaver.py", source)
    return buf.getvalue()


def _execution_role(ctx, iam) -> str:
    """A role Lambda may assume that grants nothing: the handler calls no AWS API."""
    name = ctx.unique_name("sim2real-behav-exiterr-")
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


def _invoke(lam, fn: str, event: dict) -> tuple[dict, dict, str]:
    """(response, decoded payload, decoded log tail) of one synchronous invoke."""
    resp = lam.invoke(FunctionName=fn, Payload=json.dumps(event).encode(), LogType="Tail")
    body = json.loads(resp["Payload"].read())
    tail = base64.b64decode(resp.get("LogResult") or b"").decode("utf-8", "replace")
    return resp, body, tail


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A python3.12 handler that ends its process fails the invoke with FunctionError Unhandled and a
    Runtime.ExitError document naming the request id and exit status, and the REPORT line in the
    tail carries that error type; the next invoke is served by a fresh runtime.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/troubleshooting-execution.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/python-exceptions.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_arn = _execution_role(ctx, iam)
    fn = ctx.unique_name("sim2real-behav-exiterr-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create(
        lam, FunctionName=fn, Runtime="python3.12", Handler="leaver.handler", Role=role_arn,
        Code={"ZipFile": _package(_SOURCE)}, MemorySize=128, Timeout=15,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    resp, body, _ = _invoke(lam, fn, {})
    assert ("FunctionError" not in resp, body) == (True, {"served": True, "calls": 1}), (
        f"the control invoke answered FunctionError={resp.get('FunctionError')!r} body={body!r}"
    )

    resp, body, tail = _invoke(lam, fn, {"exit_status": 7})
    request_id = resp["ResponseMetadata"]["RequestId"]
    assert (resp["StatusCode"], resp.get("FunctionError")) == (200, "Unhandled"), (
        f"StatusCode={resp['StatusCode']!r} FunctionError={resp.get('FunctionError')!r} body={body!r}"
    )
    want = {
        "errorType": "Runtime.ExitError",
        "errorMessage": f"RequestId: {request_id} Error: Runtime exited with error: exit status 7",
    }
    assert body == want, f"error document {body!r}, expected {want!r}"
    reports = re.findall(r"^REPORT RequestId: (\S+).*$", tail, re.M)
    assert reports == [request_id], f"REPORT lines name {reports!r}, not this request:\n{tail}"
    report = re.search(r"^REPORT RequestId: .*$", tail, re.M).group(0)
    assert "Status: error\tError Type: Runtime.ExitError" in report, (
        f"the REPORT line does not carry the exit error: {report!r}"
    )

    resp, body, _ = _invoke(lam, fn, {})
    assert ("FunctionError" not in resp, body) == (True, {"served": True, "calls": 1}), (
        f"after the exit FunctionError={resp.get('FunctionError')!r} body={body!r}: a fresh runtime "
        f"restarts its call count at 1"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
