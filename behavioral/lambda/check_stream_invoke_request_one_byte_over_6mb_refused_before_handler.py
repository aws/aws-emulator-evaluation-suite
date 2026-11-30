"""stream-invoke-request-one-byte-over-6mb-refused-before-handler."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stream-invoke-request-one-byte-over-6mb-refused-before-handler"
GROUP = "limits"
SERVICES = ["lambda"]

_LIMIT = 6 * 1024 * 1024

_SOURCE = (
    "import json\n"
    "def measure(event, context):\n"
    "    text = event['blob']\n"
    "    print('seen ' + text[:40].rstrip('q'))\n"
    "    return {'head': text[:40], 'size': len(json.dumps(event, separators=(',', ':')))}\n"
)


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("sizer.py", _SOURCE)
    return buf.getvalue()


def _body(marker: str, total: int) -> bytes:
    """A compact JSON object of exactly ``total`` bytes whose string starts with ``marker``."""
    frame = b'{"blob":"' + marker.encode() + b'"}'
    body = frame[:-2] + b"q" * (total - len(frame)) + b'"}'
    assert len(body) == total, f"built a {len(body)}-byte body, wanted {total}"
    return body


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raise if it keeps returning."""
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
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(interval_s)


def _role(ctx, fn_name: str) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-strsize-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn_name}:*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="own-logs", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="own-logs"), "NoSuchEntity"))
    return arn


def _stream(lam, fn: str, body: bytes) -> tuple:
    """(joined payload chunks, InvokeComplete event) of one streaming invocation."""
    resp = lam.invoke_with_response_stream(FunctionName=fn, Payload=body)
    assert resp["StatusCode"] == 200, f"streaming invoke answered {resp['StatusCode']!r}"
    chunks, complete = b"", None
    for event in resp["EventStream"]:
        if "PayloadChunk" in event:
            chunks += event["PayloadChunk"]["Payload"]
        elif "InvokeComplete" in event:
            complete = event["InvokeComplete"]
    return chunks, complete


def _log_hits(logs, group: str, marker: str) -> list:
    """Messages in ``group`` that name ``marker``; none while the group does not exist yet."""
    try:
        pages = logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, filterPattern=f'"seen {marker}"')
        return [e["message"] for page in pages for e in page["events"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return []


def _latency(observe, budget_s: float):
    """(seconds, result) until ``observe()`` first returns something truthy."""
    start = time.monotonic()
    while True:
        result = observe()
        if result:
            return time.monotonic() - start, result
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"the served invocation left no log line in {budget_s:.0f}s")
        time.sleep(2)


def _absent_for(observe, latency_s: float, floor_s: float = 10.0) -> list:
    """Everything ``observe()`` returned over ``max(floor_s, 3 * latency_s)`` seconds."""
    deadline = time.monotonic() + max(floor_s, 3 * latency_s)
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(2)


def _refusal(fn) -> tuple:
    """(code, message, HTTP status) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected the request to be refused, but it was served: {result!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """InvokeWithResponseStream delivers a request body of exactly 6 MB to the handler intact and
    refuses one byte more with 413 before the handler runs, leaving the function serviceable.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/gettingstarted-limits.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-strsize-")
    role_arn = _role(ctx, fn)

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    # A new role can take a few seconds before Lambda may assume it.
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.13", Role=role_arn,
                                Handler="sizer.measure", Code={"ZipFile": _zip()},
                                MemorySize=512, Timeout=30, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 8))
    else:
        raise AssertionError("the execution role was never assumable by Lambda")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 90})

    at_limit = ctx.unique_name("edge-")
    chunks, complete = _stream(lam, fn, _body(at_limit, _LIMIT))
    assert complete is not None and "ErrorCode" not in complete, (
        f"the at-limit stream did not complete cleanly: {complete!r}")
    served = json.loads(chunks)
    assert served == {"head": at_limit + "q" * (40 - len(at_limit)), "size": _LIMIT}, (
        f"the handler saw {served!r}, not the {_LIMIT}-byte body that starts with the marker")

    over = ctx.unique_name("over-")
    got = _refusal(lambda: lam.invoke_with_response_stream(
        FunctionName=fn, Payload=_body(over, _LIMIT + 1)))
    assert got == (
        "RequestEntityTooLargeException",
        f"{_LIMIT + 1} byte payload is too large for the RequestResponse invocation type "
        f"(limit {_LIMIT} bytes)",
        413,
    ), f"a body one byte over the limit was answered {got!r}"

    after = ctx.unique_name("after-")
    chunks, _ = _stream(lam, fn, _body(after, 2048))
    assert json.loads(chunks) == {"head": after + "q" * (40 - len(after)), "size": 2048}, (
        f"after the refusal the function served {chunks[:200]!r}")

    group = f"/aws/lambda/{fn}"
    budget = max(30.0, min(180.0, _time_left(ctx) - 120.0))
    latency, _ = _latency(lambda: _log_hits(logs, group, after), budget)
    leaked = _absent_for(lambda: _log_hits(logs, group, over), latency)
    assert leaked == [], f"the refused request still reached the handler: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
