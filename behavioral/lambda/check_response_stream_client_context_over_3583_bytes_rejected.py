"""response-stream-client-context-over-3583-bytes-rejected."""
from __future__ import annotations

import base64
import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "response-stream-client-context-over-3583-bytes-rejected"
GROUP = "response-streaming"
SERVICES = ["lambda"]

# The documented ceiling counts the decoded client context, not its base64 text.
_CC_LIMIT = 3583
_LOGS_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_SRC = (
    "import json\n"
    "def handler(event, context):\n"
    "    cc = context.client_context\n"
    "    custom = None if cc is None else cc.custom\n"
    "    print('CCSEEN ' + str((custom or {}).get('tag')))\n"
    "    return {'custom': custom}\n"
)
_TRUST = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
          "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 90.0) -> None:
    """Delete ``name`` until several consecutive reads find it gone; raise if it keeps returning."""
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


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("app.py", _SRC)
    return buf.getvalue()


def _client_context(tag: str, decoded_size: int) -> tuple[dict, str]:
    """A client context whose JSON is exactly ``decoded_size`` bytes, and its base64 form."""
    custom = {"tag": tag, "fill": ""}
    frame = len(json.dumps({"custom": custom}, separators=(",", ":")))
    custom["fill"] = "q" * (decoded_size - frame)
    raw = json.dumps({"custom": custom}, separators=(",", ":")).encode()
    assert len(raw) == decoded_size, f"built {len(raw)} bytes, wanted {decoded_size}"
    return custom, base64.b64encode(raw).decode()


def _refusal(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the ClientError ``fn`` raises; a success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["Error"].get("Message"),
                exc.response["ResponseMetadata"]["HTTPStatusCode"])
    raise AssertionError(f"the oversized client context was accepted: {result!r}")


def _seen(logs, group: str, tag: str) -> list:
    """Log events in which the handler reported the client context ``tag``."""
    try:
        resp = logs.filter_log_events(logGroupName=group, filterPattern=f'"CCSEEN {tag}"')
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise
    return [e["message"] for e in resp.get("events", [])]


def _poll(observe, what: str, since: float, budget_s: float = 120.0):
    """Seconds from ``since`` to the first truthy ``observe()``, and that result."""
    start = time.monotonic()
    while True:
        got = observe()
        if got:
            return time.monotonic() - since, got
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"{what} not seen within {budget_s}s")
        time.sleep(1.0)


def _absent_for(observe, latency_s: float) -> list:
    """Everything ``observe()`` returned over max(10 s, 3 x the control's latency)."""
    deadline = time.monotonic() + max(10.0, 3.0 * latency_s)
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(1.0)


@tags("axis:rejection", "cap:c3", "cap:c6", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data",
                "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """Through InvokeWithResponseStream a 3,583-byte decoded client context reaches the handler
    intact; one byte more is refused with InvalidRequestContentException; the handler never runs.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_InvokeWithResponseStream.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-ccst-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_LOGS_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_LOGS_POLICY), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-ccst-")
    group = f"/aws/lambda/{fn}"
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Role=role_arn, Runtime="python3.12", Handler="app.handler",
                Code={"ZipFile": _zip()}, Timeout=10, MemorySize=128, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new role is not assumable until IAM propagates it; nothing exposes that to poll.
            if "cannot be assumed" not in exc.response["Error"]["Message"] or attempt == 9:
                raise
            time.sleep(2)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120})

    nonce = uuid.uuid4().hex[:12]
    ok_tag, over_tag = f"ok{nonce}", f"over{nonce}"

    at_limit, at_limit_b64 = _client_context(ok_tag, _CC_LIMIT)
    sent = time.monotonic()
    resp = lam.invoke_with_response_stream(FunctionName=fn, Payload=b"{}",
                                           ClientContext=at_limit_b64)
    chunks, done = [], None
    for event in resp["EventStream"]:
        if "PayloadChunk" in event:
            chunks.append(event["PayloadChunk"]["Payload"])
        if "InvokeComplete" in event:
            done = event["InvokeComplete"]
    assert resp["StatusCode"] == 200, f"the stream opened with status {resp['StatusCode']!r}"
    assert done is not None and not done.get("ErrorCode"), (
        f"the {_CC_LIMIT}-byte client context stream did not complete cleanly: {done!r}"
    )
    body = json.loads(b"".join(chunks))
    assert body == {"custom": at_limit}, (
        f"the handler saw a different client context: {str(body)[:300]!r}"
    )

    _, over_b64 = _client_context(over_tag, _CC_LIMIT + 1)
    got = _refusal(lambda: lam.invoke_with_response_stream(
        FunctionName=fn, Payload=b"{}", ClientContext=over_b64))
    want = ("InvalidRequestContentException",
            f"Size of client context ({_CC_LIMIT + 1}) exceeds maximum client context size of "
            f"{_CC_LIMIT + 1}",
            400)
    assert got == want, f"one byte over the limit gave {got!r}, expected {want!r}"

    latency, _ = _poll(lambda: _seen(logs, group, ok_tag), "the at-limit invocation's log line",
                       sent)
    late = _absent_for(lambda: _seen(logs, group, over_tag), latency)
    assert late == [], f"the refused invocation still reached the handler: {late!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
