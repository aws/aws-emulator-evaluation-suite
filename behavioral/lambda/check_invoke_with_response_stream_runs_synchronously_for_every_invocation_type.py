"""invoke-with-response-stream-runs-synchronously-for-every-invocation-type."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-with-response-stream-runs-synchronously-for-every-invocation-type"
GROUP = "validation"
SERVICES = ["lambda"]

_SOURCE = (
    "import json\n"
    "\n"
    "def handler(event, context):\n"
    "    print('seen-marker=' + event['marker'])\n"
    "    return {'echo': event['marker'][::-1]}\n"
)
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_BASIC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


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
                    budget_s: float = 120.0) -> None:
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


def _latency(observe, *, budget_s: float = 120.0, poll_s: float = 1.0):
    """``(seconds, result)`` until ``observe()`` first returns something truthy."""
    start = time.monotonic()
    while True:
        result = observe()
        if result:
            return time.monotonic() - start, result
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"the positive control saw nothing in {budget_s}s")
        time.sleep(poll_s)


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("streamer.py", _SOURCE)
    return buf.getvalue()


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-iwrs-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_TRUST,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC), "NoSuchEntity"))
    return arn


def _create(lam, **kwargs) -> dict:
    """CreateFunction, retried with backoff only while the new role is not yet assumable."""
    pause = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if not (err["Code"] == "InvalidParameterValueException"
                    and "cannot be assumed" in err.get("Message", "")) or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)
    raise AssertionError("unreachable")


def _drain(stream) -> tuple[bytes, list]:
    """The concatenated PayloadChunk bytes and the InvokeComplete events of a response stream."""
    data = b""
    complete = []
    for event in stream:
        if "PayloadChunk" in event:
            data += event["PayloadChunk"]["Payload"]
        if "InvokeComplete" in event:
            complete.append(event["InvokeComplete"])
    return data, complete


@tags("axis:happy-path", "cap:c3", "cap:c6", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """InvokeWithResponseStream runs the function and streams its result for RequestResponse,
    DryRun and Event alike: each call's payload reaches the handler exactly once.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role = _execution_role(ctx)

    fn = ctx.unique_name("sim2real-behav-iwrs-fn-")
    group = f"/aws/lambda/{fn}"
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    _create(lam, FunctionName=fn, Runtime="python3.13", Handler="streamer.handler", Role=role,
            Code={"ZipFile": _zip()}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 90})

    def marker_lines(marker: str) -> list:
        try:
            events = logs.filter_log_events(
                logGroupName=group, filterPattern=f'"seen-marker={marker}"')["events"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return []
            raise
        return [e["message"] for e in events if f"seen-marker={marker}" in e["message"]]

    markers = {}
    for kind in ("RequestResponse", "DryRun", "Event"):
        marker = uuid.uuid4().hex
        markers[kind] = marker
        resp = lam.invoke_with_response_stream(
            FunctionName=fn, InvocationType=kind, Payload=json.dumps({"marker": marker}).encode())
        assert resp["StatusCode"] == 200, f"{kind}: stream status {resp['StatusCode']!r}"
        assert resp["ExecutedVersion"] == "$LATEST", (
            f"{kind}: executed version {resp['ExecutedVersion']!r}")
        data, complete = _drain(resp["EventStream"])
        assert json.loads(data) == {"echo": marker[::-1]}, f"{kind}: streamed payload {data!r}"
        assert len(complete) == 1 and "ErrorCode" not in complete[0], (
            f"{kind}: expected one InvokeComplete without an error, got {complete!r}"
        )

    for kind, marker in markers.items():
        _, lines = _latency(lambda m=marker: marker_lines(m))
        assert len(lines) == 1, f"{kind}: the handler logged its payload {len(lines)} times: {lines!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
