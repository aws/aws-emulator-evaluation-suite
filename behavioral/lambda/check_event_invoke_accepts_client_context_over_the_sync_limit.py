"""event-invoke-accepts-client-context-over-the-sync-limit."""
from __future__ import annotations

import base64
import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-invoke-accepts-client-context-over-the-sync-limit"
GROUP = "invocation-types"
SERVICES = ["lambda"]

# The synchronous ceiling counts the decoded client context, not its base64 text.
_CC_LIMIT = 3583
_LOGS_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_SRC = (
    "import json\n"
    "def handler(event, context):\n"
    "    cc = context.client_context\n"
    "    custom = None if cc is None else cc.custom\n"
    "    seen = {'context_none': cc is None, 'custom_none': custom is None}\n"
    "    print('CCSEEN ' + event['tag'] + ' ' + json.dumps(seen))\n"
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
    raise AssertionError(f"the synchronous invoke accepted the oversized context: {result!r}")


def _seen(logs, group: str, tag: str) -> list:
    """What the handler reported about its client context for each invocation tagged ``tag``."""
    try:
        resp = logs.filter_log_events(logGroupName=group, filterPattern=f'"CCSEEN {tag}"')
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise
    prefix = f"CCSEEN {tag} "
    return [json.loads(e["message"].strip()[len(prefix):]) for e in resp.get("events", [])
            if e["message"].startswith(prefix)]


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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """A RequestResponse invoke passes a 3,583-byte client context to the handler and refuses one
    byte more, yet an Event invoke accepts the larger one and runs the handler without a context.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_Invoke.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-ccea-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_LOGS_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_LOGS_POLICY), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-ccea-")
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
    ok_tag, sync_tag, event_tag = f"ok{nonce}", f"sync{nonce}", f"event{nonce}"
    at_limit, at_limit_b64 = _client_context(nonce, _CC_LIMIT)
    _, over_b64 = _client_context(nonce, _CC_LIMIT + 1)

    sent = time.monotonic()
    resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"tag": ok_tag}).encode(),
                      ClientContext=at_limit_b64)
    body = json.loads(resp["Payload"].read())
    assert resp["StatusCode"] == 200 and resp.get("FunctionError") is None, (
        f"the synchronous invoke with a {_CC_LIMIT}-byte client context failed: "
        f"status={resp['StatusCode']!r} FunctionError={resp.get('FunctionError')!r} "
        f"body={str(body)[:300]!r}"
    )
    assert body == {"custom": at_limit}, (
        f"the synchronous handler saw a different client context: {str(body)[:300]!r}"
    )

    got = _refusal(lambda: lam.invoke(FunctionName=fn,
                                      Payload=json.dumps({"tag": sync_tag}).encode(),
                                      ClientContext=over_b64))
    want = ("InvalidRequestContentException",
            f"Size of client context ({_CC_LIMIT + 1}) exceeds maximum client context size of "
            f"{_CC_LIMIT + 1}",
            400)
    assert got == want, f"the synchronous invoke over the limit gave {got!r}, expected {want!r}"

    queued = lam.invoke(FunctionName=fn, InvocationType="Event",
                        Payload=json.dumps({"tag": event_tag}).encode(), ClientContext=over_b64)
    assert queued["StatusCode"] == 202, (
        f"the Event invoke with a {_CC_LIMIT + 1}-byte client context answered "
        f"{queued['StatusCode']!r}"
    )
    latency, control = _poll(lambda: _seen(logs, group, ok_tag),
                             "the at-limit synchronous invocation's log line", sent)
    assert control == [{"context_none": False, "custom_none": False}], (
        f"the at-limit synchronous handler logged {control!r}"
    )
    _, ran = _poll(lambda: _seen(logs, group, event_tag), "the Event invocation's log line",
                   time.monotonic())
    # An Event invocation may be delivered more than once; none may carry a client context.
    assert all(seen == {"context_none": True, "custom_none": True} for seen in ran), (
        f"an Event handler was passed a client context: {ran!r}"
    )
    late = _absent_for(lambda: _seen(logs, group, sync_tag), latency)
    assert late == [], f"the refused synchronous invoke reached the handler: {late!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
