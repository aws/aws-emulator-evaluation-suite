"""gateway-connector-start-execution-runs-pinned-state-machine."""
from __future__ import annotations

import json
import time
from urllib.parse import urlsplit

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-connector-start-execution-runs-pinned-state-machine"
GROUP = "cross-service"
SERVICES = ["bedrock-agentcore", "stepfunctions"]

_MCP_VERSION = "2025-03-26"
_CONNECTOR = {"connectorId": "states", "version": "1.0.0"}
# What a tool answers while the gateway's fresh role has not propagated to STS or Step Functions.
_ROLE_NOT_READY = (
    "Failed to obtain execution role credentials",
    "The security token included in the request is invalid.",
    "because no identity-based policy allows",
)
# One Pass state whose output is computed from the input, so a run that never executed cannot
# produce it.
_DEFINITION = {
    "StartAt": "Compute",
    "States": {
        "Compute": {
            "Type": "Pass",
            "Parameters": {
                "ticket.$": "$.ticket",
                "total.$": "States.MathAdd($.base, $.extra)",
            },
            "End": True,
        }
    },
}


def _gone(fn, *codes):
    """Run a delete; only the resource's own not-found codes count as already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _wait_for(read, done, *, what, budget_s=240.0, pause_s=2.0):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    limit = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > limit:
            raise AssertionError(f"{what}: still {value!r} after {budget_s:.0f}s")
        time.sleep(pause_s)
        value = read()
    return value


def _absent(read, code):
    """A read that returns ``None`` once it answers the resource's not-found ``code``."""
    try:
        return read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == code:
            return None
        raise


def _role(ctx, iam, service, source_arn=None):
    name = ctx.unique_name("sim2real-xsvc-")
    condition = {"StringEquals": {"aws:SourceAccount": ctx.account}}
    if source_arn:
        condition["ArnLike"] = {"aws:SourceArn": source_arn}
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service},
        "Action": "sts:AssumeRole", "Condition": condition,
    }]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return name, arn


def _grant(ctx, iam, role_name, statements):
    doc = {"Version": "2012-10-17", "Statement": statements}
    iam.put_role_policy(RoleName=role_name, PolicyName="connector", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(lambda: _gone(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="connector"), "NoSuchEntity"))


def _state_machine(ctx, sfn, role_arn, definition):
    name = ctx.unique_name("sim2real-xsvc-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A fresh role's trust is not yet visible to Step Functions.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))

    def _drop():
        for page in sfn.get_paginator("list_executions").paginate(
                stateMachineArn=arn, statusFilter="RUNNING"):
            for run in page["executions"]:
                _gone(lambda a=run["executionArn"]: sfn.stop_execution(executionArn=a),
                      "ExecutionDoesNotExist")
        _gone(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist")
        # With no execution left running, a DELETING machine no longer uses its role.
        _wait_for(
            lambda: _absent(lambda: sfn.describe_state_machine(stateMachineArn=arn)["status"],
                            "StateMachineDoesNotExist"),
            lambda s: s in (None, "DELETING"), what="state machine deletion", budget_s=90.0,
        )

    ctx.on_cleanup(_drop)
    return arn, name


def _gateway(ctx, control, role_arn):
    created = control.create_gateway(
        name=ctx.unique_name("sim2real-xsvc-"), roleArn=role_arn, protocolType="MCP",
        authorizerType="AWS_IAM", tags={"sim2real": CHECK},
    )
    gid = created["gatewayId"]

    def _drop():
        _gone(lambda: control.delete_gateway(gatewayIdentifier=gid), "ResourceNotFoundException")
        _wait_for(
            lambda: _absent(lambda: control.get_gateway(gatewayIdentifier=gid)["status"],
                            "ResourceNotFoundException"),
            lambda s: s is None, what=f"gateway {gid} deletion", budget_s=180.0,
        )

    ctx.on_cleanup(_drop)
    status = _wait_for(
        lambda: control.get_gateway(gatewayIdentifier=gid)["status"],
        lambda s: s in ("READY", "FAILED"), what=f"gateway {gid} status",
    )
    assert status == "READY", f"gateway settled at {status!r}, expected 'READY'"
    return gid, created["gatewayUrl"]


def _target(ctx, control, gid, name, *, configurations):
    """A Step Functions connector target exposing one tool per configuration entry."""
    request = {
        "gatewayIdentifier": gid,
        "name": name,
        "targetConfiguration": {"mcp": {"connector": {
            "source": _CONNECTOR, "configurations": configurations}}},
        "credentialProviderConfigurations": [{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
    }
    for attempt in range(10):
        try:
            tid = control.create_gateway_target(**request)["targetId"]
            break
        except ClientError as exc:
            # The gateway re-checks that it can assume its fresh role; that is the one retried.
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "AssumeRole" not in err.get("Message", "") \
                    or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))

    def _drop():
        _gone(lambda: control.delete_gateway_target(gatewayIdentifier=gid, targetId=tid),
              "ResourceNotFoundException")
        _wait_for(
            lambda: _absent(
                lambda: control.get_gateway_target(gatewayIdentifier=gid, targetId=tid)["status"],
                "ResourceNotFoundException"),
            lambda s: s is None, what=f"target {tid} deletion", budget_s=180.0,
        )

    ctx.on_cleanup(_drop)
    status = _wait_for(
        lambda: control.get_gateway_target(gatewayIdentifier=gid, targetId=tid)["status"],
        lambda s: s in ("READY", "FAILED", "SYNCHRONIZE_UNSUCCESSFUL"), what=f"target {tid} status",
    )
    assert status == "READY", f"connector target settled at {status!r}, expected 'READY'"


class _Mcp:
    """JSON-RPC over the gateway's MCP endpoint, SigV4-signed as the check's own principal."""

    def __init__(self, ctx, signer_client, gateway_url):
        url = ctx.endpoint_url(gateway_url).rstrip("/")
        self.url = url if urlsplit(url).path.endswith("/mcp") else url + "/mcp"
        self.creds = signer_client._request_signer._credentials.get_frozen_credentials()
        self.region = ctx.region
        self.verify = ctx.http_verify
        self.seq = 0

    def call(self, method, params):
        self.seq += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self.seq, "method": method, "params": params})
        req = AWSRequest(method="POST", url=self.url, data=body, headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": _MCP_VERSION,
        })
        SigV4Auth(self.creds, "bedrock-agentcore", self.region).add_auth(req)
        resp = requests.post(self.url, data=body.encode(), headers=dict(req.headers.items()),
                             verify=self.verify, timeout=60)
        assert resp.status_code == 200, (
            f"MCP {method} answered HTTP {resp.status_code}: {resp.text[:300]!r}")
        text = resp.text.strip()
        if not text.startswith("{"):
            frames = [ln[5:].strip() for ln in text.splitlines() if ln.startswith("data:")]
            assert frames, f"MCP {method} body is neither JSON nor SSE: {text[:300]!r}"
            text = frames[-1]
        return json.loads(text)

    def tool(self, name, arguments):
        """The tool's result, retried (bounded) only while the gateway's fresh role is unusable.

        An answer naming the role's propagation means the call reached nothing downstream.
        """
        for attempt in range(10):
            answer = self.call("tools/call", {"name": name, "arguments": arguments})
            assert "result" in answer, f"tools/call {name} returned no result: {answer!r}"
            result = answer["result"]
            text = " ".join(c.get("text", "") for c in result.get("content", []))
            if not (result.get("isError") and any(m in text for m in _ROLE_NOT_READY)) \
                    or attempt == 9:
                return result
            time.sleep(min(2 ** attempt, 20))


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:e2e",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A gateway StartExecution tool runs the pinned Standard state machine on the agent's input:
    the tool hides stateMachineArn, returns executionArn and startDate, and the run's output is
    readable at Step Functions.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-connector-step-functions.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    gw_role, gw_role_arn = _role(
        ctx, iam, "bedrock-agentcore.amazonaws.com",
        f"arn:{partition}:bedrock-agentcore:{ctx.region}:{ctx.account}:*")
    _, sm_role_arn = _role(ctx, iam, "states.amazonaws.com")
    sm_arn, sm_name = _state_machine(ctx, sfn, sm_role_arn, _DEFINITION)
    _grant(ctx, iam, gw_role, [
        {"Effect": "Allow", "Action": "states:StartExecution", "Resource": sm_arn}])
    gid, gateway_url = _gateway(ctx, control, gw_role_arn)
    target = "runner"
    _target(ctx, control, gid, target, configurations=[
        {"name": "StartExecution", "parameterValues": {"stateMachineArn": sm_arn}}])
    mcp = _Mcp(ctx, agentcore, gateway_url)

    tool_name = f"{target}___StartExecution"
    listed = mcp.call("tools/list", {})
    tools = {t["name"]: t for t in listed.get("result", {}).get("tools", [])}
    assert tool_name in tools, f"tools/list lacks {tool_name!r}: {sorted(tools)!r}"
    props = tools[tool_name].get("inputSchema", {}).get("properties", {})
    assert "input" in props and "stateMachineArn" not in props, (
        f"StartExecution schema should offer input and hide the pinned stateMachineArn; "
        f"properties were {sorted(props)!r}")

    ticket = ctx.unique_name("t-")
    sent = {"ticket": ticket, "base": 19, "extra": 23}
    result = mcp.tool(tool_name, {"input": json.dumps(sent)})
    assert result.get("isError") is not True, f"StartExecution tool reported an error: {result!r}"
    started = json.loads(result["content"][0]["text"])
    assert set(started) >= {"executionArn", "startDate"}, (
        f"StartExecution tool result lacks executionArn/startDate: {started!r}")
    exec_arn = started["executionArn"]
    prefix = sm_arn.replace(":stateMachine:", ":execution:", 1) + ":"
    assert exec_arn.startswith(prefix), (
        f"execution ARN {exec_arn!r} is not an execution of the pinned state machine {sm_name!r}")
    assert isinstance(started["startDate"], (int, float)), (
        f"startDate should be a numeric epoch, got {started['startDate']!r}")

    done = _wait_for(
        lambda: sfn.describe_execution(executionArn=exec_arn),
        lambda d: d["status"] != "RUNNING", what="execution status",
    )
    assert done["status"] == "SUCCEEDED", f"execution ended {done['status']!r}, expected SUCCEEDED"
    assert done["stateMachineArn"] == sm_arn, "the execution ran a state machine other than the pin"
    assert json.loads(done["input"]) == sent, f"execution input {done['input']!r} != {sent!r}"
    assert json.loads(done["output"]) == {"ticket": ticket, "total": 42}, (
        f"execution output {done['output']!r}, expected the Pass state's sum 42 for {ticket!r}")
    runs = [e["executionArn"] for page in sfn.get_paginator("list_executions").paginate(
        stateMachineArn=sm_arn) for e in page["executions"]]
    assert runs == [exec_arn], f"the one tool call should start one execution; found {len(runs)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
