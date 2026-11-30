"""gateway-sync-execution-returns-status-output-and-timing."""
from __future__ import annotations

import json
import time

import urllib3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-sync-execution-returns-status-output-and-timing"
GROUP = "synchronous-execution"
SERVICES = ["bedrock-agentcore", "stepfunctions"]

_ROLE_NOT_READY = (
    "AccessDenied",
    "Failed to obtain execution role credentials",
    "UnrecognizedClientException",
)
# Slack for clock skew between this host and AWS when a date is bounded by the call's wall clock.
_SKEW_S = 30.0
_REJECT_ERROR = "OrderRejected"
_REJECT_CAUSE = "quantity exceeds stock"
_PRICER = {
    "StartAt": "Route",
    "States": {
        "Route": {
            "Type": "Choice",
            "Choices": [{"Variable": "$.reject", "BooleanEquals": True, "Next": "Reject"}],
            "Default": "Total",
        },
        "Reject": {"Type": "Fail", "Error": _REJECT_ERROR, "Cause": _REJECT_CAUSE},
        "Total": {
            "Type": "Pass",
            "Parameters": {"total.$": "States.MathAdd($.a, $.b)", "ref.$": "$.ref"},
            "End": True,
        },
    },
}


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A gateway StartSyncExecution tool on an Express state machine returns, in its JSON-RPC
    tool result, the execution's status, computed output and timing, and for a Fail state its
    error and cause, matching what Step Functions answers for the same input.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-connector-step-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    control = ctx.client("bedrock-agentcore-control")

    name = ctx.unique_name("sim2real-xsvc-sync-")
    sm_role = _role(ctx, iam, "states.amazonaws.com", [])
    sm_arn = _state_machine(ctx, sfn, name, "EXPRESS", _PRICER, sm_role)
    gw_role = _role(ctx, iam, "bedrock-agentcore.amazonaws.com", [
        {"Effect": "Allow", "Action": "states:StartSyncExecution", "Resource": sm_arn},
    ])
    gateway_id, url = _open_gateway(ctx, control, gw_role)
    _add_target(control, gateway_id, "pricer", [_pin("StartSyncExecution", sm_arn)])
    caller = _Caller(ctx, url)

    ref = ctx.unique_name("order-")
    a, b = int(ref[-12:-6], 16), int(ref[-6:], 16)
    accepted = json.dumps({"reject": False, "a": a, "b": b, "ref": ref})

    # The JSON-RPC reply must echo this string id; the helper asserts it on every reply.
    sent = time.time()
    result = caller.tool("pricer___StartSyncExecution", {"input": accepted}, request_id=f"call-{ref}")
    answered = time.time()
    assert sorted(result) == ["content", "isError"], f"the tool result carries fields {sorted(result)!r}"
    assert result.get("isError") is False, f"the tool call reported an error: {result!r}"
    done = json.loads(_text(result))
    assert done.get("status") == "SUCCEEDED", f"the execution ended {done.get('status')!r}: {done!r}"
    assert json.loads(done.get("output", "null")) == {"total": a + b, "ref": ref}, (
        f"the tool result carries output {done.get('output')!r}, expected total {a + b} and ref {ref!r}"
    )
    assert json.loads(done.get("input", "null")) == json.loads(accepted), (
        f"the tool result echoes input {done.get('input')!r}, expected {accepted!r}"
    )
    assert done.get("stateMachineArn") == sm_arn, (
        f"the tool result names state machine {done.get('stateMachineArn')!r}, not the pinned one"
    )
    express_prefix = f"arn:aws:states:{ctx.region}:{ctx.account}:express:{name}:{done.get('name')}:"
    assert str(done.get("executionArn", "")).startswith(express_prefix), (
        f"the execution ARN has the wrong shape: {len(str(done.get('executionArn', '')))} chars, "
        f"expected the express ARN of the pinned state machine and the execution name"
    )
    start, stop = done.get("startDate"), done.get("stopDate")
    assert all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in (start, stop)), (
        f"the tool result timing is startDate={start!r} stopDate={stop!r}, expected epoch-second numbers"
    )
    assert sent - _SKEW_S <= start <= stop <= answered + _SKEW_S, (
        f"the tool result timing startDate={start!r} stopDate={stop!r} is not epoch seconds in order "
        f"within the tool call, which ran from {sent:.3f} to {answered:.3f}"
    )

    direct = sfn.start_sync_execution(stateMachineArn=sm_arn, input=accepted)
    direct_answered = time.time()
    d_start, d_stop = direct["startDate"].timestamp(), direct["stopDate"].timestamp()
    assert start <= d_start <= d_stop <= direct_answered + _SKEW_S, (
        f"StartSyncExecution's own dates ({d_start:.3f}, {d_stop:.3f}) do not follow the tool result's "
        f"({start!r}, {stop!r}) in the same epoch-second units"
    )
    missing = sorted(k for k in direct if k != "ResponseMetadata" and k not in done)
    assert missing == [], f"the tool result lacks StartSyncExecution's fields {missing!r}"
    assert (direct["status"], json.loads(direct["output"])) == ("SUCCEEDED", {"total": a + b, "ref": ref}), (
        f"StartSyncExecution answered {direct['status']!r} with {direct.get('output')!r} for the same input"
    )

    rejected = caller.tool(
        "pricer___StartSyncExecution", {"input": json.dumps({"reject": True, "ref": ref})},
    )
    assert rejected.get("isError") is False, (
        f"a failed execution was reported as a tool error rather than a FAILED result: {rejected!r}"
    )
    failed = json.loads(_text(rejected))
    got = (failed.get("status"), failed.get("error"), failed.get("cause"), "output" in failed)
    assert got == ("FAILED", _REJECT_ERROR, _REJECT_CAUSE, False), (
        f"the Fail state surfaced as (status, error, cause, has output) {got!r}"
    )

    _close_gateway(control, gateway_id, ctx)
    _drop_state_machines(sfn, [sm_arn], ctx)


def _pin(operation, arn):
    return {"name": operation, "parameterValues": {"stateMachineArn": arn}}


def _text(result):
    content = result.get("content") or []
    assert len(content) == 1 and content[0].get("type") == "text", (
        f"the tool result does not carry exactly one text item: {result!r}"
    )
    return content[0]["text"]


def _budget(ctx, cap):
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 20.0))


def _wait(read, done, what, budget_s):
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {seen!r} after {budget_s:.0f}s")
        time.sleep(2)


def _absent(read, code):
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == code:
            return True
        raise
    return False


def _role(ctx, iam, principal, statements):
    name = ctx.unique_name("sim2real-xsvc-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_quiet(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(
            RoleName=name, PolicyName="grant",
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
        )
        ctx.on_cleanup(_quiet(lambda: iam.delete_role_policy(RoleName=name, PolicyName="grant"), "NoSuchEntity"))
    return arn


def _quiet(undo, *gone):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return run_undo


def _state_machine(ctx, sfn, name, kind, definition, role_arn):
    # A new role is not assumable by Step Functions at once; CreateStateMachine says so.
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn, type=kind,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda: _drop_state_machines(sfn, [arn], ctx, cap=20.0))
    return arn


def _drop_state_machines(sfn, arns, ctx, cap=240.0):
    """Delete every state machine, then wait until each one reads as gone."""
    for arn in arns:
        _quiet(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a), "StateMachineDoesNotExist")()
    _wait(
        lambda: [a for a in arns if not _absent(
            lambda a=a: sfn.describe_state_machine(stateMachineArn=a), "StateMachineDoesNotExist")],
        lambda left: not left, "state machine deletion", _budget(ctx, cap),
    )


def _open_gateway(ctx, control, role_arn):
    name = ctx.unique_name("sim2real-xsvc-gw-")
    for attempt in range(8):
        try:
            made = control.create_gateway(
                name=name, roleArn=role_arn, protocolType="MCP", authorizerType="AWS_IAM",
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    gateway_id = made["gatewayId"]
    ctx.on_cleanup(lambda: _close_gateway(control, gateway_id, ctx, cap=25.0))
    url = made.get("gatewayUrl")
    assert url, f"CreateGateway returned no gatewayUrl: {sorted(made)!r}"
    assert not (why := ctx.published_url_mismatch(url)), why
    status = _wait(
        lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
        lambda s: s != "CREATING", "gateway creation", _budget(ctx, 240.0),
    )
    assert status == "READY", f"the gateway settled at {status!r}, expected 'READY'"
    return gateway_id, url


def _add_target(control, gateway_id, name, configurations):
    target_id = control.create_gateway_target(
        gatewayIdentifier=gateway_id, name=name,
        targetConfiguration={"mcp": {"connector": {
            "source": {"connectorId": "states"}, "configurations": configurations,
        }}},
        credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
    )["targetId"]
    status = _wait(
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id)["status"],
        lambda s: s not in ("CREATING", "UPDATING", "SYNCHRONIZING"), f"target {name} creation", 240.0,
    )
    assert status == "READY", f"the {name!r} connector target settled at {status!r}, expected 'READY'"


def _close_gateway(control, gateway_id, ctx, cap=180.0):
    """Delete each target, then the gateway, waiting until each is gone."""
    budget = _budget(ctx, cap)
    try:
        pages = control.get_paginator("list_gateway_targets").paginate(gatewayIdentifier=gateway_id)
        target_ids = [t["targetId"] for page in pages for t in page.get("items", [])]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for target_id in target_ids:
        _quiet(lambda t=target_id: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=t),
               "ResourceNotFoundException")()
    for target_id in target_ids:
        _wait(
            lambda t=target_id: _absent(
                lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=t),
                "ResourceNotFoundException"),
            bool, "target deletion", budget,
        )
    _quiet(lambda: control.delete_gateway(gatewayIdentifier=gateway_id), "ResourceNotFoundException")()
    _wait(
        lambda: _absent(lambda: control.get_gateway(gatewayIdentifier=gateway_id), "ResourceNotFoundException"),
        bool, "gateway deletion", budget,
    )


class _Caller:
    """SigV4-signed JSON-RPC calls to the gateway's MCP endpoint, as the check's own principal."""

    def __init__(self, ctx, url):
        self._ctx = ctx
        self._url = url
        signer = ctx.client("bedrock-agentcore")._request_signer._credentials
        self._creds = signer.get_frozen_credentials() if hasattr(signer, "get_frozen_credentials") else signer
        self._pool = urllib3.PoolManager()
        self._next = 0

    def call(self, method, params, request_id=None):
        self._next += 1
        rid = self._next if request_id is None else request_id
        body = json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params}).encode()
        headers = {
            "content-type": "application/json",
            "accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2025-03-26",
        }
        signed = AWSRequest(method="POST", url=self._url, data=body, headers=headers)
        SigV4Auth(self._creds, "bedrock-agentcore", self._ctx.region).add_auth(signed)
        dial, extra = self._ctx.endpoint_route(self._url)
        resp = self._pool.request(
            "POST", dial, body=body, headers={**dict(signed.headers.items()), **extra}, retries=False,
        )
        text = resp.data.decode("utf-8", "replace")
        assert resp.status == 200, f"MCP {method} answered HTTP {resp.status}: {text[:300]!r}"
        reply = _decode(text)
        assert reply.get("jsonrpc") == "2.0" and reply.get("id") == rid, (
            f"MCP {method} reply does not echo jsonrpc 2.0 and id {rid!r}: {text[:300]!r}"
        )
        assert "error" not in reply, f"MCP {method} returned a JSON-RPC error: {reply['error']!r}"
        return reply

    def tool(self, name, arguments, request_id=None):
        """One tools/call, retried while the gateway's new service role is not yet usable."""
        for attempt in range(10):
            reply = self.call("tools/call", {"name": name, "arguments": arguments}, request_id)
            result = reply["result"]
            if not (result.get("isError") and _role_not_ready(result)):
                return result
            time.sleep(min(2 ** attempt, 10))
        return result


def _role_not_ready(result):
    """A tool error the gateway answers while its new service role is not yet assumable."""
    text = json.dumps(result)
    return any(sign in text for sign in _ROLE_NOT_READY)


def _decode(text):
    body = text.strip()
    if body.startswith("{"):
        return json.loads(body)
    frames = [ln[5:].strip() for ln in body.splitlines() if ln.startswith("data:")]
    assert frames, f"the MCP reply is neither JSON nor an event stream: {text[:300]!r}"
    return json.loads(frames[-1])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
