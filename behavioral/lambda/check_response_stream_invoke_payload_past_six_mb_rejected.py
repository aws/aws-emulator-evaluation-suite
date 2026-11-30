"""response-stream-invoke-payload-past-six-mb-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "response-stream-invoke-payload-past-six-mb-rejected"
GROUP = "invoke-payload-limits"
SERVICES = ["lambda"]

# 6 MB as the Lambda quotas page counts it (1 MB = 1,048,576 bytes)
_LIMIT = 6 * 1024 * 1024

_HANDLER = """
exports.handler = awslambda.streamifyResponse(async (event, responseStream) => {
  responseStream.write(JSON.stringify({ padLength: event.pad.length }));
  responseStream.write(JSON.stringify({ head: event.pad.slice(0, 4) }));
  responseStream.end();
});
"""

_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.js", source)
    return buf.getvalue()


def _body(total: int) -> bytes:
    """A JSON object of exactly ``total`` bytes: one string member padded out with 'q'."""
    frame = len(b'{"pad":""}')
    body = b'{"pad":"' + b"q" * (total - frame) + b'"}'
    assert len(body) == total, f"built a {len(body)}-byte body, wanted {total}"
    return body


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; returning normally fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, budget_s: float = 120.0) -> None:
    """Delete ``name`` until three reads in a row find it absent; raise when the budget ends."""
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
            assert time.monotonic() < deadline, f"log group {name} kept reappearing"
            time.sleep(2)


def _make_function(ctx, lam, name: str, role_arn: str) -> None:
    """CreateFunction, retrying only while the new role cannot be assumed yet."""
    pause = 2.0
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="nodejs22.x", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": _zip(_HANDLER)},
                MemorySize=512, Timeout=30, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            assert attempt < 9, f"role still not assumable: {err['Message']!r}"
            time.sleep(pause)  # IAM propagation has no readable state
            pause = min(pause * 1.5, 10.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _streamed(answer) -> tuple[bytes, list]:
    """The concatenated PayloadChunk bytes and every InvokeComplete trailer of a stream."""
    body, trailers = b"", []
    for event in answer["EventStream"]:
        if "PayloadChunk" in event:
            body += event["PayloadChunk"]["Payload"]
        elif "InvokeComplete" in event:
            trailers.append(event["InvokeComplete"])
    return body, trailers


@tags("axis:rejection", "cap:c3", "cap:c6", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """InvokeWithResponseStream hands a 6 MB request payload whole to a streaming handler and
    refuses one byte more with an error naming the limit; the function still streams after it.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-paystream-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUME,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-paystream-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _make_function(ctx, lam, fn, role_arn)
    pad = _LIMIT - len(b'{"pad":""}')
    want = json.dumps({"padLength": pad}, separators=(",", ":")) + '{"head":"qqqq"}'

    first = lam.invoke_with_response_stream(FunctionName=fn, Payload=_body(_LIMIT))
    assert first["StatusCode"] == 200, f"a 6 MB streamed invoke answered {first['StatusCode']!r}"
    body, trailers = _streamed(first)
    assert body.decode() == want, f"the stream carried {body[:200]!r}, expected {want!r}"
    assert len(trailers) == 1 and "ErrorCode" not in trailers[0], (
        f"the stream ended with trailers {trailers!r}, expected one without an error"
    )

    got = _refusal(lambda: lam.invoke_with_response_stream(
        FunctionName=fn, Payload=_body(_LIMIT + 1)))
    expected = (
        "RequestEntityTooLargeException",
        f"{_LIMIT + 1} byte payload is too large for the RequestResponse invocation type "
        f"(limit {_LIMIT} bytes)",
    )
    assert got == expected, f"a {_LIMIT + 1}-byte payload was answered {got!r}, expected {expected!r}"

    again = lam.invoke_with_response_stream(FunctionName=fn, Payload=_body(_LIMIT))
    body, trailers = _streamed(again)
    assert body.decode() == want and len(trailers) == 1 and "ErrorCode" not in trailers[0], (
        f"after the refusal the stream carried {body[:200]!r} with trailers {trailers!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
