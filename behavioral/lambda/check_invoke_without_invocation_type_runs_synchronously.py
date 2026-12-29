"""invoke-without-invocation-type-runs-synchronously."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-without-invocation-type-runs-synchronously"
GROUP = "invocation"
SERVICES = ["lambda"]

_SOURCE = """\
def handler(event, context):
    if event.get("explode"):
        raise ValueError("refusing order " + event["order"])
    print("finished order " + event["order"])
    return {"order": event["order"], "request": context.aws_request_id}
"""

_POLICY_ARN = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 10, interval_s: float = 2.0,
                    budget_s: float = 150.0) -> None:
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


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _create_function(lam, **kwargs) -> str:
    """CreateFunction, retried while the new execution role is not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            # IAM propagation exposes no condition to poll; the retry is what makes it correct.
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _wait_active(lam, ctx, fn: str) -> None:
    """Poll the function until it is Active; Failed or a timeout raises."""
    left = ctx.time_left()
    cap = 180.0 if left is None else max(5.0, min(180.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        cfg = lam.get_function_configuration(FunctionName=fn)
        if cfg["State"] == "Failed":
            raise AssertionError(f"the function reached State=Failed: {cfg.get('StateReasonCode')!r}")
        if cfg["State"] == "Active" and cfg.get("LastUpdateStatus") in (None, "Successful"):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the function was still {cfg['State']!r} after {cap}s")
        time.sleep(2)


def _logged(logs, group: str, line: str) -> bool:
    """Whether any event in ``group`` holds ``line``; an absent group holds none."""
    kwargs = {"logGroupName": group, "filterPattern": f'"{line}"'}
    try:
        while True:
            page = logs.filter_log_events(**kwargs)
            if any(line in e["message"] for e in page["events"]):
                return True
            token = page.get("nextToken")
            if not token:
                return False
            kwargs["nextToken"] = token
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """Invoke with no InvocationType runs the handler to completion before answering: the result,
    the handler's own request id in the tail log, and a raised error arrive in the same response.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_Invoke.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-syncdef-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_POLICY_ARN)
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.detach_role_policy(RoleName=r, PolicyArn=_POLICY_ARN), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-syncdef-fn-")
    ctx.on_cleanup(lambda g=f"/aws/lambda/{fn}": _reap_log_group(logs, g))
    _create_function(
        lam, FunctionName=fn, Runtime="python3.13", Handler="app.handler", Role=role_arn,
        Code={"ZipFile": _package()}, Timeout=10, MemorySize=128, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda f=fn: lam.delete_function(FunctionName=f),
                             "ResourceNotFoundException"))
    _wait_active(lam, ctx, fn)

    order = ctx.unique_name("ord-")
    out = lam.invoke(FunctionName=fn, LogType="Tail",
                     Payload=json.dumps({"order": order}).encode())
    body = json.loads(out["Payload"].read())
    assert out["StatusCode"] == 200, f"a default invoke answered status {out['StatusCode']!r}"
    assert "FunctionError" not in out, f"a default invoke reported {out.get('FunctionError')!r}"
    assert out.get("ExecutedVersion") == "$LATEST", (
        f"a default invoke executed version {out.get('ExecutedVersion')!r}"
    )
    assert set(body) == {"order", "request"} and body["order"] == order, (
        f"a default invoke returned {body!r}"
    )
    request_id = body["request"]
    assert isinstance(request_id, str) and len(request_id) == 36, (
        f"the handler saw a request id shaped {type(request_id).__name__} of "
        f"length {len(str(request_id))}"
    )
    tail = base64.b64decode(out["LogResult"]).decode()
    assert f"finished order {order}" in tail, "the tail log lacks the handler's own log line"
    assert f"END RequestId: {request_id}" in tail, (
        "the tail log does not end the invocation whose request id the handler returned"
    )

    failing = ctx.unique_name("ord-")
    bad = lam.invoke(FunctionName=fn, Payload=json.dumps({"order": failing, "explode": True}))
    err = json.loads(bad["Payload"].read())
    assert bad["StatusCode"] == 200, f"a failing default invoke answered {bad['StatusCode']!r}"
    assert bad.get("FunctionError") == "Unhandled", (
        f"a failing default invoke reported FunctionError {bad.get('FunctionError')!r}"
    )
    assert err.get("errorType") == "ValueError", f"the error payload was {err!r}"
    assert err.get("errorMessage") == f"refusing order {failing}", f"the error payload was {err!r}"

    # The asynchronous form of the same request answers before the handler, with no result,
    # and the handler still runs later: its own log line arrives in the function's log group.
    later = ctx.unique_name("ord-")
    queued = lam.invoke(FunctionName=fn, InvocationType="Event",
                        Payload=json.dumps({"order": later}).encode())
    queued_body = queued["Payload"].read()
    assert queued["StatusCode"] == 202, f"an Event invoke answered {queued['StatusCode']!r}"
    assert queued_body == b"", f"an Event invoke returned a body {queued_body!r}"
    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 90.0))
    deadline = time.monotonic() + cap
    while not _logged(logs, f"/aws/lambda/{fn}", f"finished order {later}"):
        if time.monotonic() > deadline:
            raise AssertionError(f"the queued event's handler log line did not arrive in {cap}s")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
