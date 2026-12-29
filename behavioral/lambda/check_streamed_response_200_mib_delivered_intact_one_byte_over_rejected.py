"""streamed-response-200-mib-delivered-intact-one-byte-over-rejected."""

from __future__ import annotations

import hashlib
import io
import json
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "streamed-response-200-mib-delivered-intact-one-byte-over-rejected"
GROUP = "invocation"
SERVICES = ["lambda"]

# Fixed for every account: the function configuration, deployment and execution quotas table
# (gettingstarted-limits.html) lists "200 MB for each streamed response" among the quotas that
# "can't be changed", and Service Quotas offers no Lambda quota for it.
_STREAM_CAP = 200 * 1024 * 1024
_BLOCK = 1024 * 1024
_STREAM_TIMEOUT_S = 600

# Block i of the body is _BLOCK bytes of the letter 'a' + i % 26; the last block is cut short.
_GUEST = """\
const { pipeline } = require("node:stream/promises");
const { Readable } = require("node:stream");

const BLOCK = 1024 * 1024;

function* blocks(total) {
  let sent = 0;
  let index = 0;
  while (sent < total) {
    const size = Math.min(BLOCK, total - sent);
    yield Buffer.alloc(size, 97 + (index % 26));
    sent += size;
    index += 1;
  }
}

exports.handler = awslambda.streamifyResponse(async (event, responseStream) => {
  await pipeline(Readable.from(blocks(event.bytes)), responseStream);
});
"""


def _expected_digest(total: int) -> str:
    digest = hashlib.sha256()
    sent, index = 0, 0
    while sent < total:
        size = min(_BLOCK, total - sent)
        digest.update(bytes([97 + index % 26]) * size)
        sent += size
        index += 1
    return digest.hexdigest()


def _package() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.js", _GUEST)
    return out.getvalue()


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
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


def _exec_role(ctx, fn_name: str) -> str:
    """A role Lambda can assume, allowed to write only to this function's existing log group.

    Without logs:CreateLogGroup a log flush landing after teardown cannot recreate the group.
    """
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-strcap-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    group = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn_name}"
    logs_policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                       "Resource": [group, f"{group}:*"]}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="own-logs", PolicyDocument=json.dumps(logs_policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="own-logs"), "NoSuchEntity"))
    return arn


def _create_when_role_visible(lam, **kwargs) -> dict:
    """CreateFunction, retried while a new role is not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err.get("Message", ""):
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _drain(lam, fn: str, total: int) -> tuple[int, str, dict | None]:
    """``(bytes, sha256, InvokeComplete)`` of one streamed invoke asking for ``total`` bytes."""
    resp = lam.invoke_with_response_stream(FunctionName=fn, Payload=json.dumps({"bytes": total}))
    assert resp["StatusCode"] == 200, f"InvokeWithResponseStream answered {resp['StatusCode']!r}"
    digest = hashlib.sha256()
    received = 0
    complete = None
    for event in resp["EventStream"]:
        if "PayloadChunk" in event:
            chunk = event["PayloadChunk"]["Payload"]
            digest.update(chunk)
            received += len(chunk)
        elif "InvokeComplete" in event:
            complete = event["InvokeComplete"]
    return received, digest.hexdigest(), complete


@tags("axis:rejection", "cap:c3", "cap:c6", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A streamed response of exactly 200 MiB reaches the caller byte for byte and completes cleanly;
    one byte more ends the stream with InvokeComplete ErrorCode Function.ResponseSizeTooLarge,
    after bytes that are an unaltered start of the body.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/gettingstarted-limits.html
    """
    lam = ctx.client("lambda", config=Config(read_timeout=_STREAM_TIMEOUT_S, retries={"max_attempts": 1}))
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-strcap-")
    role = _exec_role(ctx, fn)
    group = f"/aws/lambda/{fn}"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))

    _create_when_role_visible(
        lam, FunctionName=fn, Runtime="nodejs22.x", Role=role, Handler="index.handler",
        Code={"ZipFile": _package()}, Timeout=_STREAM_TIMEOUT_S, MemorySize=512,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    got, digest, complete = _drain(lam, fn, _STREAM_CAP)
    assert complete is not None and "ErrorCode" not in complete, (
        f"a 200 MiB stream must complete cleanly; it ended with {complete!r} after {got} bytes"
    )
    assert got == _STREAM_CAP, f"a 200 MiB stream delivered {got} bytes, not {_STREAM_CAP}"
    assert digest == _expected_digest(_STREAM_CAP), "the 200 MiB body arrived with altered bytes"

    got, digest, complete = _drain(lam, fn, _STREAM_CAP + 1)
    assert complete is not None, f"the over-limit stream ended with no InvokeComplete after {got} bytes"
    # AWS names the error by code alone: the completion event carries no ErrorDetails.
    assert complete == {"ErrorCode": "Function.ResponseSizeTooLarge"}, (
        f"one byte past 200 MiB ended with {complete!r} after {got} bytes"
    )
    assert digest == _expected_digest(got), (
        f"the {got} bytes the over-limit stream delivered are not the start of the body written"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
