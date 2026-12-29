"""stream-buffered-result-past-six-mb-streams-whole-while-invoke-refuses-it."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'stream-buffered-result-past-six-mb-streams-whole-while-invoke-refuses-it'
GROUP = 'response-stream'
SERVICES = ['lambda']

_SOURCE = (
    "def handler(event, context):\n"
    "    return {'token': event['token'], 'fill': 'z' * event['size']}\n"
)
_SIZE = 7_000_000  # past the 6 MB buffered cap
_TOO_LARGE = re.compile(
    r"Response payload size exceeded maximum allowed payload size \(\d+ bytes\)\.")
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_BASIC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent; raise if not."""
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
                raise AssertionError(f"log group {name} kept coming back for {budget_s}s")
            time.sleep(interval_s)


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _SOURCE)
    return buf.getvalue()


def _role(ctx, iam) -> str:
    """An execution role of this check's own, with basic logging only."""
    name = ctx.unique_name("sim2real-behav-big-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC)
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.detach_role_policy(RoleName=n, PolicyArn=_BASIC), "NoSuchEntity"))
    return arn


def _settled(ctx, lam, name: str) -> None:
    """Poll until the function is Active and its last update is no longer in progress."""
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(5.0, min(120.0, left - 60)))
    while True:
        conf = lam.get_function_configuration(FunctionName=name)
        if conf["State"] == "Active" and conf.get("LastUpdateStatus", "Successful") == "Successful":
            return
        assert conf["State"] in ("Pending", "Active"), (
            f"function became {conf['State']!r}: {conf.get('StateReason')!r}")
        assert conf.get("LastUpdateStatus") != "Failed", (
            f"update failed: {conf.get('LastUpdateStatusReason')!r}")
        assert time.monotonic() < deadline, f"function not settled at the deadline: {conf['State']!r}"
        time.sleep(2)


def _create_function(ctx, lam, name: str, role_arn: str, handler: str) -> None:
    """CreateFunction, retried only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler=handler,
                Code={"ZipFile": _zip()}, Timeout=10, MemorySize=128, Tags={"sim2real": CHECK})
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _stream(lam, name: str, token: str, size: int) -> dict:
    """One streaming invoke: its status, chunk bytes and completions."""
    resp = lam.invoke_with_response_stream(
        FunctionName=name, Payload=json.dumps({"token": token, "size": size}).encode())
    data, complete = b"", []
    for event in resp["EventStream"]:
        if "PayloadChunk" in event:
            data += event["PayloadChunk"]["Payload"]
        elif "InvokeComplete" in event:
            complete.append(event["InvokeComplete"])
    return {"status": resp["StatusCode"], "data": data, "complete": complete}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """A buffered handler's 7 MB result, which Invoke replaces with Function.ResponseSizeTooLarge,
    reaches the caller whole through InvokeWithResponseStream.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/configuration-response-streaming.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-behav-big-")
    role_arn = _role(ctx, ctx.client("iam"))
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    _create_function(ctx, lam, name, role_arn, "index.handler")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _settled(ctx, lam, name)

    buffered = lam.invoke(FunctionName=name,
                          Payload=json.dumps({"token": uuid.uuid4().hex, "size": _SIZE}).encode())
    assert buffered["StatusCode"] == 200, f"buffered invoke answered {buffered['StatusCode']!r}"
    assert buffered.get("FunctionError") == "Unhandled", (
        f"buffered invoke FunctionError {buffered.get('FunctionError')!r}")
    refused = json.loads(buffered["Payload"].read())
    assert refused.get("errorType") == "Function.ResponseSizeTooLarge", (
        f"buffered invoke returned {str(refused)[:300]!r}")
    assert _TOO_LARGE.fullmatch(str(refused.get("errorMessage"))), (
        f"buffered invoke errorMessage {str(refused.get('errorMessage'))[:300]!r}")

    token = uuid.uuid4().hex
    streamed = _stream(lam, name, token, _SIZE)
    assert streamed["status"] == 200, f"stream invoke answered {streamed['status']!r}"
    assert len(streamed["complete"]) == 1 and "ErrorCode" not in streamed["complete"][0], (
        f"stream completion {streamed['complete']!r}")
    result = json.loads(streamed["data"])
    assert result.get("token") == token, f"streamed token {result.get('token')!r}, sent {token!r}"
    fill = result.get("fill", "")
    assert fill == "z" * _SIZE, (
        f"streamed fill holds {len(fill)} characters ({set(fill)!r}), expected {_SIZE} of 'z'")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
