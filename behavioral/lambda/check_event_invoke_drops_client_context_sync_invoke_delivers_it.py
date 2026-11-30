"""event-invoke-drops-client-context-sync-invoke-delivers-it."""
from __future__ import annotations

import base64
import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-invoke-drops-client-context-sync-invoke-delivers-it"
GROUP = "invocation-types"
SERVICES = ["lambda"]

_LOGS_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_SRC = (
    "import json\n"
    "def handler(event, context):\n"
    "    cc = context.client_context\n"
    "    custom = None if cc is None else cc.custom\n"
    "    seen = {'context_none': cc is None, 'custom': custom}\n"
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


def _seen(logs, group: str, tag: str) -> list:
    """The client contexts the handler reported for the invocation tagged ``tag``."""
    try:
        resp = logs.filter_log_events(logGroupName=group, filterPattern=f'"CCSEEN {tag}"')
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise
    prefix = f"CCSEEN {tag} "
    return [json.loads(e["message"].strip()[len(prefix):]) for e in resp.get("events", [])
            if e["message"].startswith(prefix)]


def _poll(observe, what: str, budget_s: float = 120.0):
    """The first truthy ``observe()``; raises when the budget runs out."""
    start = time.monotonic()
    while True:
        got = observe()
        if got:
            return got
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"{what} not seen within {budget_s}s")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """The same client context reaches a RequestResponse handler intact but is not passed to the
    handler of an Event invocation, which still runs and sees no client context at all.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_Invoke.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-ccev-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_LOGS_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_LOGS_POLICY), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-ccev-")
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
    custom = {"app": "orders", "build": nonce}
    cc_b64 = base64.b64encode(json.dumps({"custom": custom}).encode()).decode()

    sync_tag, event_tag = f"sync{nonce}", f"event{nonce}"
    resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"tag": sync_tag}).encode(),
                      ClientContext=cc_b64)
    body = json.loads(resp["Payload"].read())
    assert resp["StatusCode"] == 200 and resp.get("FunctionError") is None, (
        f"the synchronous invoke failed: status={resp['StatusCode']!r} "
        f"FunctionError={resp.get('FunctionError')!r} body={body!r}"
    )
    assert body == {"custom": custom}, f"a synchronous handler saw client context {body!r}"

    queued = lam.invoke(FunctionName=fn, InvocationType="Event",
                        Payload=json.dumps({"tag": event_tag}).encode(), ClientContext=cc_b64)
    assert queued["StatusCode"] == 202, f"the Event invoke answered {queued['StatusCode']!r}"

    sync_seen = _poll(lambda: _seen(logs, group, sync_tag), "the synchronous handler's log line")
    assert sync_seen == [{"context_none": False, "custom": custom}], (
        f"the synchronous handler logged {sync_seen!r}"
    )
    event_seen = _poll(lambda: _seen(logs, group, event_tag), "the Event handler's log line")
    # An Event invocation may be delivered more than once; every delivery must lack the context.
    assert all(seen == {"context_none": True, "custom": None} for seen in event_seen), (
        f"the Event invocation's handler logged {event_seen!r}, expected no client context"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
