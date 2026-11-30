"""gateway-pinned-state-machine-override-rejected."""
from __future__ import annotations

import json
import time

import urllib3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-pinned-state-machine-override-rejected"
GROUP = "parameter-pinning"
SERVICES = ["bedrock-agentcore", "stepfunctions"]

_ROLE_NOT_READY = (
    "AccessDenied",
    "Failed to obtain execution role credentials",
    "UnrecognizedClientException",
)
_STAMP = {
    "StartAt": "Stamp",
    "States": {"Stamp": {"Type": "Pass", "Parameters": {"order.$": "$.order"}, "End": True}},
}


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A gateway StartExecution tool hides its pinned stateMachineArn, and a call that passes
    one is refused and starts no execution anywhere, although the gateway role may start both
    machines; the same call without it runs the pinned machine.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-connector-step-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    control = ctx.client("bedrock-agentcore-control")

    sm_role = _role(ctx, iam, "states.amazonaws.com", [])
    pinned_name = ctx.unique_name("sim2real-xsvc-pin-")
    pinned = _state_machine(ctx, sfn, pinned_name, "STANDARD", _STAMP, sm_role)
    other = _state_machine(ctx, sfn, ctx.unique_name("sim2real-xsvc-alt-"), "STANDARD", _STAMP, sm_role)
    # The role allows both machines, so only the pin can refuse the second one.
    gw_role = _role(ctx, iam, "bedrock-agentcore.amazonaws.com", [
        {"Effect": "Allow", "Action": "states:StartExecution", "Resource": [pinned, other]},
    ])
    gateway_id, url = _open_gateway(ctx, control, gw_role)
    _add_target(control, gateway_id, "orders", [_pin("StartExecution", pinned)])
    caller = _Caller(ctx, url)

    tools = {t["name"]: t for t in caller.call("tools/list", {})["result"]["tools"]}
    props = sorted(tools.get("orders___StartExecution", {}).get("inputSchema", {}).get("properties", {}))
    assert props == ["input"], f"the pinned StartExecution tool advertises {props!r}, expected only input"

    order = ctx.unique_name("order-")
    payload = json.dumps({"order": order})
    ok = caller.tool("orders___StartExecution", {"input": payload})
    assert ok.get("isError") is False, f"StartExecution on the pinned machine failed: {ok!r}"
    control_arn = json.loads(_text(ok)).get("executionArn")
    control_prefix = f"arn:aws:states:{ctx.region}:{ctx.account}:execution:{pinned_name}:"
    assert isinstance(control_arn, str) and control_arn.startswith(control_prefix), (
        f"the gateway's StartExecution returned an executionArn of the wrong shape: "
        f"{type(control_arn).__name__} of {len(str(control_arn))} chars, expected an execution of the pinned machine"
    )
    ran = sfn.describe_execution(executionArn=control_arn)
    assert (ran["stateMachineArn"], json.loads(ran["input"])) == (pinned, {"order": order}), (
        "the control execution did not run the pinned machine with the agent's input"
    )

    refused = caller.tool("orders___StartExecution", {"input": payload, "stateMachineArn": other})
    assert refused.get("isError") is True, f"the override was not a tool error: {refused!r}"
    assert _text(refused) == (
        "IllegalArgumentException - Invalid request parameters: cannot set parameter(s): [/stateMachineArn]"
    ), f"the override was refused with {_text(refused)!r}"

    on_pinned = _wait(
        lambda: _executions(sfn, pinned), lambda seen: control_arn in seen,
        "the control execution in the pinned machine's list", _budget(ctx, 60.0),
    )
    on_other = _executions(sfn, other)
    assert (on_other, on_pinned) == ([], [control_arn]), (
        f"after the refused override the other machine has {len(on_other)} execution(s) and the "
        f"pinned one {len(on_pinned)}, expected 0 and only the control's"
    )

    _wait(
        lambda: sfn.describe_execution(executionArn=control_arn)["status"],
        lambda s: s != "RUNNING", "control execution completion", _budget(ctx, 60.0),
    )
    _close_gateway(control, gateway_id, ctx)
    _drop_state_machines(sfn, [pinned, other], ctx)


def _executions(sfn, arn):
    pages = sfn.get_paginator("list_executions").paginate(stateMachineArn=arn)
    return [e["executionArn"] for page in pages for e in page["executions"]]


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
