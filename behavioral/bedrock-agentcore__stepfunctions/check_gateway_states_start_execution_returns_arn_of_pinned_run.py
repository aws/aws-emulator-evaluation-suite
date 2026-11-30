"""gateway-states-start-execution-returns-arn-of-pinned-run."""
from __future__ import annotations

import json
import re
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-states-start-execution-returns-arn-of-pinned-run"
GROUP = "connector"
SERVICES = ["bedrock-agentcore", "stepfunctions"]

# What a tool call answers while a just-created gateway role is not yet assumable.
_ROLE_NOT_READY = "Failed to obtain execution role credentials"

_DEFINITION = {
    "StartAt": "Stamp",
    "States": {
        "Stamp": {
            "Type": "Pass",
            "Parameters": {"seen.$": "$.ticket", "stage": "stamped"},
            "End": True,
        }
    },
}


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


def _wait_gone(read, not_found, what, budget_s=240.0):
    """Poll ``read`` until it raises ``not_found``; raise if it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == not_found:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still readable {budget_s:.0f}s after its delete")
        time.sleep(2)


def _settle(read, field, budget_s, what):
    """Poll ``read()[field]`` until it leaves its in-progress values; return the final value."""
    deadline = time.monotonic() + budget_s
    while True:
        body = read()
        value = body[field]
        if value not in ("CREATING", "UPDATING", "SYNCHRONIZING", "RUNNING"):
            return value, body
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {value!r} after {budget_s:.0f}s")
        time.sleep(2)


def _make_role(ctx, iam, service, policy):
    """A role only ``service`` in this account may assume, carrying ``policy`` inline."""
    name = ctx.unique_name("sim2real-xsvc-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": service},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity"
        )
    )
    return arn


def _signer(ctx):
    """Sign raw gateway requests as the same principal every ctx client uses."""
    creds = ctx.client("bedrock-agentcore")._request_signer._credentials
    return creds.get_frozen_credentials() if hasattr(creds, "get_frozen_credentials") else creds


def _rpc(ctx, url, creds, method, params, rid):
    """One SigV4-signed JSON-RPC request to the gateway's MCP endpoint; the decoded reply."""
    body = json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
    req = AWSRequest(
        method="POST",
        url=url,
        data=body.encode(),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    SigV4Auth(creds, "bedrock-agentcore", ctx.region).add_auth(req)
    resp = requests.post(
        url, data=body.encode(), headers=dict(req.headers.items()), verify=ctx.http_verify,
        timeout=60,
    )
    assert resp.status_code == 200, (
        f"MCP {method} answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    )
    text = resp.text.strip()
    if not text.startswith("{"):
        frames = [ln[5:].strip() for ln in text.splitlines() if ln.startswith("data:")]
        assert frames, f"MCP {method} reply is neither JSON nor SSE: {text[:300]!r}"
        text = frames[-1]
    reply = json.loads(text)
    assert "result" in reply, f"MCP {method} returned no result: {reply!r}"
    return reply["result"]


def _call_tool(ctx, url, creds, tool, arguments, rid):
    """``tools/call``, retrying only while the fresh gateway role is not yet assumable."""
    for attempt in range(8):
        result = _rpc(ctx, url, creds, "tools/call", {"name": tool, "arguments": arguments}, rid)
        text = result["content"][0]["text"]
        if not (result.get("isError") and _ROLE_NOT_READY in text):
            return result
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError(f"{tool} still refused for access after 8 attempts: {text[:300]!r}")


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A gateway StartExecution tool returns the executionArn of a run of the pinned Standard
    state machine, which Step Functions then reports with the input the agent passed.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-connector-step-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    control = ctx.client("bedrock-agentcore-control")

    sm_name = ctx.unique_name("sim2real-xsvc-sm-")
    sm_arn = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{sm_name}"
    exec_role = _make_role(ctx, iam, "states.amazonaws.com", {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}],
    })
    gw_role = _make_role(ctx, iam, "bedrock-agentcore.amazonaws.com", {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "states:StartExecution", "Resource": sm_arn},
        ],
    })

    for attempt in range(8):
        try:
            created = sfn.create_state_machine(
                name=sm_name, definition=json.dumps(_DEFINITION), roleArn=exec_role,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )
            break
        except ClientError as exc:
            # A just-created role is not yet assumable by Step Functions.
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            time.sleep(min(2 ** attempt, 15))
    else:
        raise AssertionError("CreateStateMachine kept refusing the new execution role")
    ctx.on_cleanup(lambda: _wait_gone(
        lambda: sfn.describe_state_machine(stateMachineArn=sm_arn),
        "StateMachineDoesNotExist", "state machine",
    ))
    ctx.on_cleanup(_teardown(
        lambda: sfn.delete_state_machine(stateMachineArn=sm_arn), "StateMachineDoesNotExist"
    ))
    assert created["stateMachineArn"] == sm_arn, (
        f"CreateStateMachine returned {created['stateMachineArn']!r}, expected {sm_arn!r}"
    )

    gw = control.create_gateway(
        name=ctx.unique_name("sim2real-xsvc-gw-"), roleArn=gw_role, protocolType="MCP",
        authorizerType="AWS_IAM", tags={"sim2real": CHECK},
    )
    gw_id = gw["gatewayId"]
    ctx.on_cleanup(lambda: _wait_gone(
        lambda: control.get_gateway(gatewayIdentifier=gw_id),
        "ResourceNotFoundException", "gateway",
    ))
    ctx.on_cleanup(_teardown(
        lambda: control.delete_gateway(gatewayIdentifier=gw_id), "ResourceNotFoundException"
    ))
    status, body = _settle(lambda: control.get_gateway(gatewayIdentifier=gw_id), "status", 300,
                           "gateway")
    assert status == "READY", f"gateway settled at {status!r}: {body.get('statusReasons')!r}"

    target_name = ctx.unique_name("flows")
    tgt = control.create_gateway_target(
        gatewayIdentifier=gw_id,
        name=target_name,
        targetConfiguration={"mcp": {"connector": {
            "source": {"connectorId": "states"},
            "configurations": [
                {"name": "StartExecution", "parameterValues": {"stateMachineArn": sm_arn}},
            ],
        }}},
        credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
    )
    tgt_id = tgt["targetId"]
    ctx.on_cleanup(lambda: _wait_gone(
        lambda: control.get_gateway_target(gatewayIdentifier=gw_id, targetId=tgt_id),
        "ResourceNotFoundException", "gateway target",
    ))
    ctx.on_cleanup(_teardown(
        lambda: control.delete_gateway_target(gatewayIdentifier=gw_id, targetId=tgt_id),
        "ResourceNotFoundException",
    ))
    status, body = _settle(
        lambda: control.get_gateway_target(gatewayIdentifier=gw_id, targetId=tgt_id),
        "status", 300, "gateway target",
    )
    assert status == "READY", f"target settled at {status!r}: {body.get('statusReasons')!r}"

    url = ctx.endpoint_url(gw["gatewayUrl"])
    creds = _signer(ctx)
    tool = f"{target_name}___StartExecution"
    listed = _rpc(ctx, url, creds, "tools/list", {}, 1)
    by_name = {t["name"]: t for t in listed["tools"]}
    assert tool in by_name, f"tools/list offers {sorted(by_name)!r}, not {tool!r}"
    props = by_name[tool]["inputSchema"].get("properties", {})
    assert "input" in props and "stateMachineArn" not in props, (
        f"{tool} advertises {sorted(props)!r}; expected input and no pinned stateMachineArn"
    )

    ticket = ctx.unique_name("t-")
    sent = {"ticket": ticket}
    result = _call_tool(ctx, url, creds, tool, {"input": json.dumps(sent)}, 2)
    assert result.get("isError") is False, f"{tool} reported an error: {result!r}"
    started = json.loads(result["content"][0]["text"])
    exec_arn = started.get("executionArn", "")
    shape = rf"arn:aws:states:{ctx.region}:{ctx.account}:execution:{re.escape(sm_name)}:[0-9a-f-]+"
    assert re.fullmatch(shape, exec_arn), (
        f"tool result executionArn has the wrong shape: {started!r}"
    )

    status, desc = _settle(lambda: sfn.describe_execution(executionArn=exec_arn), "status", 120,
                           "execution")
    assert desc["stateMachineArn"] == sm_arn, (
        f"the run belongs to {desc['stateMachineArn']!r}, not the pinned machine {sm_arn!r}"
    )
    assert json.loads(desc["input"]) == sent, (
        f"the run's input is {desc['input']!r}, expected {sent!r}"
    )
    assert status == "SUCCEEDED", f"the run ended {status!r}: {desc.get('cause')!r}"
    assert json.loads(desc["output"]) == {"seen": ticket, "stage": "stamped"}, (
        f"the run's output is {desc['output']!r}, expected the ticket stamped"
    )

    listed_runs = [
        e["executionArn"]
        for page in sfn.get_paginator("list_executions").paginate(stateMachineArn=sm_arn)
        for e in page["executions"]
    ]
    assert listed_runs == [exec_arn], (
        f"the pinned machine lists {len(listed_runs)} run(s); expected only the gateway's one"
    )

    # Dismantle in order here, where the waits fit the check's budget; the cleanups find it gone.
    control.delete_gateway_target(gatewayIdentifier=gw_id, targetId=tgt_id)
    _wait_gone(lambda: control.get_gateway_target(gatewayIdentifier=gw_id, targetId=tgt_id),
               "ResourceNotFoundException", "gateway target")
    control.delete_gateway(gatewayIdentifier=gw_id)
    sfn.delete_state_machine(stateMachineArn=sm_arn)
    _wait_gone(lambda: control.get_gateway(gatewayIdentifier=gw_id),
               "ResourceNotFoundException", "gateway")
    _wait_gone(lambda: sfn.describe_state_machine(stateMachineArn=sm_arn),
               "StateMachineDoesNotExist", "state machine")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
