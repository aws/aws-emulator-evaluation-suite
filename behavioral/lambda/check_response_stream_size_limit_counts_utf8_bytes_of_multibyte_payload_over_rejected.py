"""response-stream-size-limit-counts-utf8-bytes-of-multibyte-payload-over-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "response-stream-size-limit-counts-utf8-bytes-of-multibyte-payload-over-rejected"
GROUP = "limits"
SERVICES = ["lambda"]

_SYNC_LIMIT = 6 * 1024 * 1024
_HANDLER = (
    "def measure(event, context):\n"
    "    print('measured ' + event['mark'])\n"
    "    text = event['text']\n"
    "    return {'mark': event['mark'], 'chars': len(text), 'alphabet': sorted(set(text))}\n"
)
_LOG_BUDGET_S = 120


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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("measure.py", _HANDLER)
    return buf.getvalue()


def _function(ctx, lam) -> str:
    """A Python function that reports the length and alphabet of the text it was handed."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-mbstr-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    basic = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
    iam.attach_role_policy(RoleName=role, PolicyArn=basic)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=role, PolicyArn=basic),
                             "NoSuchEntity"))

    name = ctx.unique_name("sim2real-mbstr-")
    logs = ctx.client("logs")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    # IAM may take a few seconds before Lambda can assume a new role.
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=name, Runtime="python3.13", Role=role_arn,
                                Handler="measure.measure", Code={"ZipFile": _package()},
                                MemorySize=1024, Timeout=30, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            time.sleep(min(2 ** attempt, 8))
    else:
        raise AssertionError("Lambda never accepted the new execution role")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return name


def _two_byte_body(mark: str, size: int) -> tuple:
    """A JSON body of exactly ``size`` UTF-8 bytes whose text is mostly two-byte letters.

    Returns the body and the text it carries.
    """
    room = size - len(json.dumps({"mark": mark, "text": ""}).encode())
    text = "é" * (room // 2) + "a" * (room % 2)
    body = json.dumps({"mark": mark, "text": text}, ensure_ascii=False).encode()
    assert len(body) == size, f"built a {len(body)}-byte body, wanted {size}"
    return body, text


def _refused(call) -> tuple:
    """(HTTP status, code, message) of the error ``call`` raises; a success raises."""
    try:
        result = call()
    except ClientError as exc:
        return (exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    raise AssertionError(f"the request was expected to be refused, but it was served: {result!r}")


def _stream(lam, name: str, payload: bytes) -> dict:
    """The handler result one streamed invocation carries; a status or stream error raises."""
    resp = lam.invoke_with_response_stream(FunctionName=name, Payload=payload)
    body, complete = b"", None
    for event in resp["EventStream"]:
        if "PayloadChunk" in event:
            body += event["PayloadChunk"]["Payload"]
        elif "InvokeComplete" in event:
            complete = event["InvokeComplete"]
    assert resp["StatusCode"] == 200, f"the stream answered status {resp['StatusCode']!r}"
    assert complete is not None and "ErrorCode" not in complete, (
        f"the stream ended with InvokeComplete {complete!r}")
    return json.loads(body)


def _measured_marks(logs, group: str, marks: list) -> set:
    found = set()
    for mark in marks:
        try:
            pages = logs.get_paginator("filter_log_events").paginate(
                logGroupName=group, filterPattern=f'"measured {mark}"')
            if any(page["events"] for page in pages):
                found.add(mark)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return found


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """InvokeWithResponseStream counts its 6 MiB request limit in UTF-8 bytes: a two-byte-letter body
    of exactly 6291456 bytes streams back measured intact, and one byte more is refused unhandled.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/gettingstarted-limits.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    name = _function(ctx, lam)
    at_mark, over_mark, after_mark = (ctx.unique_name(p) for p in ("at-", "ov-", "af-"))

    at_body, at_text = _two_byte_body(at_mark, _SYNC_LIMIT)
    result = _stream(lam, name, at_body)
    assert result == {"mark": at_mark, "chars": len(at_text), "alphabet": sorted(set(at_text))}, (
        f"the handler measured {result!r}; it was streamed {len(at_text)} characters")

    over_body, over_text = _two_byte_body(over_mark, _SYNC_LIMIT + 1)
    assert len(over_text) < _SYNC_LIMIT, "the refused body must stay under the limit in characters"
    refusal = _refused(lambda: lam.invoke_with_response_stream(FunctionName=name,
                                                               Payload=over_body))
    assert refusal == (
        413, "RequestEntityTooLargeException",
        f"{_SYNC_LIMIT + 1} byte payload is too large for the RequestResponse invocation type "
        f"(limit {_SYNC_LIMIT} bytes)",
    ), f"a {len(over_text)}-character, {len(over_body)}-byte body was answered {refusal!r}"

    after = _stream(lam, name, json.dumps({"mark": after_mark, "text": "é"},
                                          ensure_ascii=False).encode())
    assert after == {"mark": after_mark, "chars": 1, "alphabet": ["é"]}, (
        f"the later small stream returned {after!r}")

    # The later invocation's line arriving bounds the window in which the refused one could log.
    group = f"/aws/lambda/{name}"
    deadline = time.monotonic() + _LOG_BUDGET_S
    seen = _measured_marks(logs, group, [at_mark, over_mark, after_mark])
    while not {at_mark, after_mark} <= seen and time.monotonic() < deadline:
        time.sleep(2)
        seen = _measured_marks(logs, group, [at_mark, over_mark, after_mark])
    assert seen == {at_mark, after_mark}, (
        f"handler log lines exist for {sorted(seen)!r}; the refused body must never be handled")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
