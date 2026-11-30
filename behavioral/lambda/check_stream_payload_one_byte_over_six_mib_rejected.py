"""stream-payload-one-byte-over-six-mib-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stream-payload-one-byte-over-six-mib-rejected"
GROUP = "response-streaming"
SERVICES = ["lambda"]

_SOURCE = """\
import json


def handler(event, context):
    print("STREAM-MARK " + str(event.get("mark")))
    return {"mark": event.get("mark"), "padding": len(event.get("pad", ""))}
"""

_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_LOGS_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
# The invocation request payload ceiling is a fixed Lambda limit, not an adjustable quota.
_CEILING = 6 * 1024 * 1024


def _undo(fn, *gone: str):
    """Cleanup calling ``fn``; only the listed not-found codes count as already deleted."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _drop_log_group(logs, group: str, budget_s: float = 150.0) -> None:
    """Delete ``group`` until three reads in a row find it gone; a late flush can recreate it."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {group!r} kept reappearing for {budget_s}s")
            time.sleep(2)


def _package() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _SOURCE)
    return out.getvalue()


def _make_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-strm-sz-")[:64]
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_ASSUME,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_LOGS_POLICY)
    ctx.on_cleanup(_undo(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_LOGS_POLICY), "NoSuchEntity"))
    return arn


def _make_function(ctx, lam, role: str) -> str:
    """A buffered Python function with no tenancy configuration, Active once created."""
    name = ctx.unique_name("sim2real-strm-sz-")[:64]
    logs = ctx.client("logs")
    ctx.on_cleanup(lambda: _drop_log_group(logs, f"/aws/lambda/{name}"))
    code = _package()
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="main.handler", Role=role,
                Code={"ZipFile": code}, Timeout=30, MemorySize=512,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new role takes a few seconds before Lambda can assume it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_undo(lambda: lam.delete_function(FunctionName=name),
                         "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name


def _body(mark: str, size: int) -> bytes:
    """A JSON object carrying ``mark``, padded to exactly ``size`` bytes."""
    shell = json.dumps({"mark": mark, "pad": ""}).encode()
    out = json.dumps({"mark": mark, "pad": "p" * (size - len(shell))}).encode()
    assert len(out) == size, f"built a {len(out)}-byte body, wanted {size}"
    return out


def _stream(lam, name: str, payload: bytes) -> dict:
    """InvokeWithResponseStream, its chunks joined and decoded, with the completion event."""
    resp = lam.invoke_with_response_stream(FunctionName=name, Payload=payload)
    chunks, done = [], None
    for event in resp["EventStream"]:
        if "PayloadChunk" in event:
            chunks.append(event["PayloadChunk"]["Payload"])
        elif "InvokeComplete" in event:
            done = event["InvokeComplete"]
    assert resp["StatusCode"] == 200, f"stream status {resp['StatusCode']!r}, expected 200"
    assert done is not None and not done.get("ErrorCode"), f"stream completion {done!r}"
    return json.loads(b"".join(chunks))


def _refusal(call) -> tuple:
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused, but it returned {result!r}")


def _marks_logged(logs, name: str, marks: list) -> set:
    """The ``marks`` the function's log group records as handled."""
    seen = set()
    for page in logs.get_paginator("filter_log_events").paginate(
            logGroupName=f"/aws/lambda/{name}", filterPattern='"STREAM-MARK"'):
        for ev in page["events"]:
            for mark in marks:
                if f"STREAM-MARK {mark}" in ev["message"]:
                    seen.add(mark)
    return seen


def _logged_when(logs, name: str, marks: list, want: set, budget_s: float = 240.0) -> set:
    """Poll the log group until every mark in ``want`` is recorded; return every mark seen."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            seen = _marks_logged(logs, name, marks)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            seen = set()
        if want <= seen:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"marks {sorted(want)!r} never reached the log group; saw {sorted(seen)!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """InvokeWithResponseStream accepts a request payload of exactly 6 MiB and refuses one byte more
    with RequestEntityTooLargeException before the handler runs.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/gettingstarted-limits.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = _make_function(ctx, lam, _make_role(ctx))
    at, over, after = (ctx.unique_name(p) for p in ("at-limit-", "over-limit-", "after-"))

    at_body = _body(at, _CEILING)
    first = _stream(lam, fn, at_body)
    pad = len(at_body) - len(json.dumps({"mark": at, "pad": ""}))
    assert first == {"mark": at, "padding": pad}, f"the 6 MiB stream returned {first!r}"

    code, message = _refusal(lambda: lam.invoke_with_response_stream(
        FunctionName=fn, Payload=_body(over, _CEILING + 1)))
    assert code == "RequestEntityTooLargeException", (
        f"a payload one byte over 6 MiB gave code {code!r}, expected RequestEntityTooLargeException")
    # The message states the refused size, that it is too large, and the limit in bytes.
    assert message.startswith(f"{_CEILING + 1} byte payload is too large") and message.endswith(
        f"(limit {_CEILING} bytes)"), f"a payload one byte over 6 MiB gave message {message!r}"

    last = _stream(lam, fn, json.dumps({"mark": after}).encode())
    assert last == {"mark": after, "padding": 0}, f"the stream after the refusal returned {last!r}"

    # The later control's log line arriving bounds the window in which the refused one could have.
    seen = _logged_when(logs, fn, [at, over, after], {at, after})
    assert seen == {at, after}, (
        f"handled marks were {sorted(seen)!r}; the oversize request must never reach the handler")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
