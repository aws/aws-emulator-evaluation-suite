"""stream-buffered-timeout-reports-unhandled-with-timed-out-payload."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stream-buffered-timeout-reports-unhandled-with-timed-out-payload"
GROUP = "invoke"
SERVICES = ["lambda"]

_TIMEOUT_S = 3
_REQUEST_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_SOURCE = """
import time

def handler(event, context):
    if event.get("hold_s"):
        time.sleep(event["hold_s"])
    return {"done": event.get("tag")}
"""


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("worker.py", _SOURCE)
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


def _reap_log_group(logs, name: str, budget_s: float = 60.0) -> None:
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s:.0f}s")
            time.sleep(2)


def _stream(lam, fn: str, event: dict) -> dict:
    """Invoke through the response stream and collect the chunks and the completion event."""
    resp = lam.invoke_with_response_stream(FunctionName=fn, Payload=json.dumps(event).encode())
    chunks, completes = [], []
    for ev in resp["EventStream"]:
        if "PayloadChunk" in ev:
            chunks.append(ev["PayloadChunk"]["Payload"])
        if "InvokeComplete" in ev:
            completes.append(ev["InvokeComplete"])
    request_id = resp["ResponseMetadata"]["RequestId"]
    assert _REQUEST_ID.fullmatch(request_id), f"the streamed invoke's request id was {request_id!r}"
    return {
        "status": resp["StatusCode"],
        "request_id": request_id,
        "body": b"".join(chunks).decode(),
        "completes": completes,
    }


@tags("axis:rejection", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A buffered function that outruns its timeout through InvokeWithResponseStream ends with
    InvokeComplete ErrorCode Unhandled and a Sandbox.Timedout payload naming the request and timeout.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda", config=Config(read_timeout=60, retries={"max_attempts": 2}))
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-stream-to-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-stream-to-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.12", Role=role_arn, Handler="worker.handler",
                Code={"ZipFile": _package()}, Timeout=_TIMEOUT_S, MemorySize=256,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A just-created role is refused until IAM propagates it to Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 8))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120})

    tag = ctx.unique_name("t-")
    control = _stream(lam, fn, {"tag": tag})
    assert control["status"] == 200, f"the in-time streamed invoke returned {control['status']!r}"
    assert json.loads(control["body"]) == {"done": tag}, f"in-time body was {control['body']!r}"
    assert len(control["completes"]) == 1 and "ErrorCode" not in control["completes"][0], (
        f"an in-time invoke must end with one InvokeComplete and no ErrorCode: {control['completes']!r}"
    )

    late = _stream(lam, fn, {"tag": tag, "hold_s": _TIMEOUT_S + 6})
    assert late["status"] == 200, f"the timed-out stream still answers 200, got {late['status']!r}"
    assert len(late["completes"]) == 1, (
        f"the timed-out stream carried {len(late['completes'])} InvokeComplete events, expected 1"
    )
    code = late["completes"][0].get("ErrorCode")
    assert code == "Unhandled", f"InvokeComplete.ErrorCode after a timeout was {code!r}, expected 'Unhandled'"
    payload = json.loads(late["body"])
    expected = {
        "errorType": "Sandbox.Timedout",
        "errorMessage": f"RequestId: {late['request_id']} Error: Task timed out after "
                        f"{_TIMEOUT_S:.2f} seconds",
    }
    assert payload == expected, f"the timed-out stream's payload was {payload!r}, expected {expected!r}"

    sync = lam.invoke(FunctionName=fn, Payload=json.dumps({"tag": tag, "hold_s": _TIMEOUT_S + 6}).encode())
    sync_body = json.loads(sync["Payload"].read())
    assert sync.get("FunctionError") == "Unhandled", (
        f"the same timeout through Invoke reported FunctionError {sync.get('FunctionError')!r}"
    )
    assert sync_body.get("errorType") == "Sandbox.Timedout", (
        f"the same timeout through Invoke reported errorType {sync_body.get('errorType')!r}"
    )

    again = _stream(lam, fn, {"tag": tag})
    assert json.loads(again["body"]) == {"done": tag} and "ErrorCode" not in again["completes"][0], (
        f"the function did not serve an in-time stream after the timeouts: {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
