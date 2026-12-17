"""gateway-target-pinning-one-operation-to-two-state-machines-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-target-pinning-one-operation-to-two-state-machines-rejected"
GROUP = "connector"
SERVICES = ["bedrock-agentcore", "stepfunctions"]

_MACHINE = {"StartAt": "Echo", "States": {"Echo": {"Type": "Pass", "End": True}}}
# Tool errors a gateway answers while its new service role is not yet usable.
_ROLE_PENDING = (
    "Failed to obtain execution role credentials",
    "The security token included in the request is invalid.",
    "because no identity-based policy allows",
)


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, ok, what, budget_s):
    """Read until ``ok(value)`` holds, every 2 s; raise naming the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle in {budget_s:.0f}s; last {value!r}"[:600])
        time.sleep(2)


def _gone(read, code, what, budget_s=240.0):
    """Poll ``read`` until it raises ``code``."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == code:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still readable {budget_s:.0f}s after its delete")
        time.sleep(2)


def _released(sfn, arn, budget_s=120.0):
    """Wait until the deleted machine is gone or DELETING with nothing running, so its role is idle."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
            running = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING" and not running:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the state machine is {status!r} {budget_s:.0f}s after its delete")
        time.sleep(2)


def _role(ctx, iam, principal, statements):
    """A role ``principal`` assumes for this account only, with ``statements`` inline."""
    name = ctx.unique_name("sim2real-xsvc-pin-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": principal},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name, PolicyName="grant",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="grant"), "NoSuchEntity"
    ))
    return arn


class _Mcp:
    """A SigV4-signed JSON-RPC caller for one gateway's MCP endpoint."""

    def __init__(self, ctx, gateway_url):
        base = ctx.endpoint_url(gateway_url).rstrip("/")
        self.url = base if base.endswith("/mcp") else base + "/mcp"
        self.ctx = ctx
        c = ctx.client("sts").get_session_token(DurationSeconds=1800)["Credentials"]
        self.creds = Credentials(c["AccessKeyId"], c["SecretAccessKey"], c["SessionToken"])
        self.seq = 0

    def rpc(self, method, params):
        self.seq += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self.seq, "method": method, "params": params})
        req = AWSRequest(method="POST", url=self.url, data=body.encode(), headers={
            "Content-Type": "application/json", "Accept": "application/json, text/event-stream",
        })
        SigV4Auth(self.creds, "bedrock-agentcore", self.ctx.region).add_auth(req)
        resp = requests.post(self.url, data=body.encode(), headers=dict(req.headers.items()),
                             verify=self.ctx.http_verify, timeout=60)
        assert resp.status_code == 200, f"{method} answered HTTP {resp.status_code}: {resp.text[:300]!r}"
        text = resp.text.strip()
        if not text.startswith("{"):
            events = [ln[5:].strip() for ln in text.splitlines() if ln.startswith("data:")]
            assert events, f"{method} reply is neither JSON nor an event stream: {text[:300]!r}"
            text = events[-1]
        reply = json.loads(text)
        assert "result" in reply, f"{method} returned no result: {reply!r}"
        return reply["result"]

    def tool(self, name, arguments):
        """``tools/call``, retried while the gateway's fresh role is not yet usable."""
        for attempt in range(9):
            result = self.rpc("tools/call", {"name": name, "arguments": arguments})
            text = json.dumps(result)
            if not (result.get("isError") and any(m in text for m in _ROLE_PENDING)):
                return result
            time.sleep(min(2 ** attempt, 20))
        raise AssertionError(f"{name} kept answering a role error: {text[:300]!r}")


def _payload(result, tool):
    assert result.get("isError") is False, f"{tool} reported an error: {result!r}"
    return json.loads(result["content"][0]["text"])


def _machine(ctx, sfn, role_arn):
    """A Standard Pass machine under a fresh name; its delete waits until it is gone."""
    name = ctx.unique_name("sim2real-xsvc-pin-")
    arn = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{name}"
    for attempt in range(8):
        try:
            created = sfn.create_state_machine(
                name=name, definition=json.dumps(_MACHINE), roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # Step Functions cannot assume a role IAM has not yet propagated.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda: _released(sfn, arn))
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                             "StateMachineDoesNotExist"))
    assert created == arn, f"CreateStateMachine returned {created!r}, expected {arn!r}"
    return arn


def _target_request(gw, name, configurations):
    return {
        "gatewayIdentifier": gw,
        "name": name,
        "targetConfiguration": {"mcp": {"connector": {
            "source": {"connectorId": "states"}, "configurations": configurations,
        }}},
        "credentialProviderConfigurations": [{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
    }


def _start_pin(machine):
    return {"name": "StartExecution", "parameterValues": {"stateMachineArn": machine}}


def _add_target(ctx, control, request):
    """CreateGatewayTarget, retried while the gateway cannot yet see its role; waits for READY."""
    gw = request["gatewayIdentifier"]
    for attempt in range(8):
        try:
            target = control.create_gateway_target(**request)["targetId"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "role" not in err["Message"].lower() or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda: _gone(
        lambda: control.get_gateway_target(gatewayIdentifier=gw, targetId=target),
        "ResourceNotFoundException", "gateway target"))
    ctx.on_cleanup(_teardown(
        lambda: control.delete_gateway_target(gatewayIdentifier=gw, targetId=target),
        "ResourceNotFoundException"))
    settled = _until(lambda: control.get_gateway_target(gatewayIdentifier=gw, targetId=target),
                     lambda t: t["status"] not in ("CREATING", "UPDATING", "SYNCHRONIZING"),
                     "gateway target", 300)
    assert settled["status"] == "READY", (
        f"target settled {settled['status']!r}: {settled.get('statusReasons')!r}"
    )
    return target


def _refusal(ctx, control, request):
    """The (code, message) CreateGatewayTarget answers; an accepted target is removed and fails."""
    try:
        made = control.create_gateway_target(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    gw, target = request["gatewayIdentifier"], made["targetId"]
    ctx.on_cleanup(_teardown(
        lambda: control.delete_gateway_target(gatewayIdentifier=gw, targetId=target),
        "ResourceNotFoundException"))
    raise AssertionError(f"a target pinning StartExecution twice was accepted: {made.get('status')!r}")


def _runs(sfn, machine):
    pages = sfn.get_paginator("list_executions").paginate(stateMachineArn=machine)
    return sorted(e["executionArn"] for page in pages for e in page["executions"])


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A Step Functions connector target pins each operation to one state machine: one target
    configuring StartExecution for two machines is refused, while a target per machine runs each.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-connector-step-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    control = ctx.client("bedrock-agentcore-control")

    machine_role = _role(ctx, iam, "states.amazonaws.com", [
        {"Effect": "Deny", "Action": "*", "Resource": "*"},
    ])
    first = _machine(ctx, sfn, machine_role)
    second = _machine(ctx, sfn, machine_role)
    gateway_role = _role(ctx, iam, "bedrock-agentcore.amazonaws.com", [
        {"Effect": "Allow", "Action": "states:StartExecution", "Resource": [first, second]},
    ])

    gateway = control.create_gateway(
        name=ctx.unique_name("sim2real-xsvc-pingw-")[:48], roleArn=gateway_role,
        protocolType="MCP", authorizerType="AWS_IAM", tags={"sim2real": CHECK},
    )
    gw = gateway["gatewayId"]
    ctx.on_cleanup(lambda: _gone(lambda: control.get_gateway(gatewayIdentifier=gw),
                                 "ResourceNotFoundException", "gateway"))
    ctx.on_cleanup(_teardown(lambda: control.delete_gateway(gatewayIdentifier=gw),
                             "ResourceNotFoundException"))
    ready = _until(lambda: control.get_gateway(gatewayIdentifier=gw),
                   lambda g: g["status"] not in ("CREATING", "UPDATING"), "gateway", 300)
    assert ready["status"] == "READY", f"gateway settled {ready['status']!r}: {ready.get('statusReasons')!r}"

    # The legal neighbour first, so the gateway is known to accept a connector target at all.
    targets = [_add_target(ctx, control, _target_request(gw, "alpha", [_start_pin(first)]))]

    both = _target_request(gw, "both", [_start_pin(first), _start_pin(second)])
    got = _refusal(ctx, control, both)
    assert got == (
        "ValidationException",
        "Connector target validation failed: Duplicate configuration name 'StartExecution'.",
    ), f"CreateGatewayTarget answered {got!r}"

    names = sorted(
        t["name"]
        for page in control.get_paginator("list_gateway_targets").paginate(gatewayIdentifier=gw)
        for t in page["items"]
    )
    assert names == ["alpha"], f"the gateway lists targets {names!r} after the refusal"

    targets.append(_add_target(ctx, control, _target_request(gw, "beta", [_start_pin(second)])))

    mcp = _Mcp(ctx, gateway["gatewayUrl"])
    listed = sorted(t["name"] for t in mcp.rpc("tools/list", {})["tools"])
    assert listed == ["alpha___StartExecution", "beta___StartExecution"], (
        f"tools/list offers {listed!r}"
    )
    ran = {}
    for target, machine in (("alpha", first), ("beta", second)):
        tool = f"{target}___StartExecution"
        ran[machine] = _payload(mcp.tool(tool, {"input": json.dumps({"via": target})}), tool)[
            "executionArn"
        ]
    for machine, arn in ran.items():
        seen = _until(lambda m=machine: _runs(sfn, m), lambda r: r != [], "pinned machine's runs", 60)
        assert seen == [arn], f"a pinned machine lists {len(seen)} run(s) other than its own tool's"
        done = _until(lambda a=arn: sfn.describe_execution(executionArn=a),
                      lambda d: d["status"] != "RUNNING", "pinned run", 60)
        assert (done["status"], done["stateMachineArn"]) == ("SUCCEEDED", machine), (
            f"a tool's run ended {done['status']!r} on a different machine than its target's pin"
        )

    # Dismantle in order here, where the waits fit the check's budget; the cleanups find it gone.
    for target in targets:
        control.delete_gateway_target(gatewayIdentifier=gw, targetId=target)
    for target in targets:
        _gone(lambda t=target: control.get_gateway_target(gatewayIdentifier=gw, targetId=t),
              "ResourceNotFoundException", "gateway target")
    control.delete_gateway(gatewayIdentifier=gw)
    for machine in (first, second):
        sfn.delete_state_machine(stateMachineArn=machine)
    _gone(lambda: control.get_gateway(gatewayIdentifier=gw), "ResourceNotFoundException", "gateway")
    for machine in (first, second):
        _released(sfn, machine)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
