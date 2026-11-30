"""gateway-states-start-sync-execution-returns-express-result."""
from __future__ import annotations

import json
import re
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-states-start-sync-execution-returns-express-result"
GROUP = "connector"
SERVICES = ["bedrock-agentcore", "stepfunctions"]

_DEFINITION = {
    "StartAt": "Quote",
    "States": {
        "Quote": {
            "Type": "Pass",
            "Parameters": {
                "ref.$": "$.ref",
                "total.$": "States.MathAdd($.base, $.extra)",
                "label.$": "States.Format('quote {} of {}', $.ref, $.base)",
            },
            "End": True,
        }
    },
}

# What a tool call answers while a just-created gateway role is not yet assumable.
_ROLE_NOT_READY = "Failed to obtain execution role credentials"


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


def _policy(*statements):
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


def _make_role(ctx, iam, service, policy):
    """A role only ``service`` in this account may assume, carrying ``policy`` inline."""
    name = ctx.unique_name("sim2real-xsvc-role-")
    trust = {
        "Effect": "Allow",
        "Principal": {"Service": service},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=_policy(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=policy)
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity"
        )
    )
    return name, arn


def _create_state_machine(ctx, sfn, name, definition, role_arn, kind):
    """Create a state machine, waiting out a fresh execution role; its delete waits until gone."""
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn, type=kind,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created role is not yet assumable by Step Functions.
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            time.sleep(min(2 ** attempt, 15))
    else:
        raise AssertionError("CreateStateMachine kept refusing the new execution role")
    ctx.on_cleanup(lambda: _wait_gone(
        lambda: sfn.describe_state_machine(stateMachineArn=arn),
        "StateMachineDoesNotExist", "state machine",
    ))
    ctx.on_cleanup(_teardown(
        lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist"
    ))
    return arn


def _open_gateway(ctx, control, role_arn, configurations):
    """An AWS_IAM MCP gateway with one states connector target; (gateway, target, url, name)."""
    gw = control.create_gateway(
        name=ctx.unique_name("sim2real-xsvc-gw-"), roleArn=role_arn, protocolType="MCP",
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

    target_name = ctx.unique_name("wf")
    tgt_id = control.create_gateway_target(
        gatewayIdentifier=gw_id,
        name=target_name,
        targetConfiguration={"mcp": {"connector": {
            "source": {"connectorId": "states"}, "configurations": configurations,
        }}},
        credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
    )["targetId"]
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
    return gw_id, tgt_id, ctx.endpoint_url(gw["gatewayUrl"]), target_name


def _dismantle(control, sfn, gw_id, tgt_id, sm_arns):
    """Delete target, gateway and machines in order, each proven gone before the next step."""
    control.delete_gateway_target(gatewayIdentifier=gw_id, targetId=tgt_id)
    _wait_gone(lambda: control.get_gateway_target(gatewayIdentifier=gw_id, targetId=tgt_id),
               "ResourceNotFoundException", "gateway target")
    control.delete_gateway(gatewayIdentifier=gw_id)
    for arn in sm_arns:
        sfn.delete_state_machine(stateMachineArn=arn)
    _wait_gone(lambda: control.get_gateway(gatewayIdentifier=gw_id),
               "ResourceNotFoundException", "gateway")
    for arn in sm_arns:
        _wait_gone(lambda a=arn: sfn.describe_state_machine(stateMachineArn=a),
                   "StateMachineDoesNotExist", "state machine")


def _signer(ctx):
    """Sign raw gateway requests as the same principal every ctx client uses."""
    creds = ctx.client("bedrock-agentcore")._request_signer._credentials
    return creds.get_frozen_credentials() if hasattr(creds, "get_frozen_credentials") else creds


def _rpc(ctx, url, creds, method, params, rid):
    """One SigV4-signed JSON-RPC request to the gateway's MCP endpoint; the decoded result."""
    body = json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params}).encode()
    req = AWSRequest(
        method="POST", url=url, data=body,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    SigV4Auth(creds, "bedrock-agentcore", ctx.region).add_auth(req)
    resp = requests.post(url, data=body, headers=dict(req.headers.items()),
                         verify=ctx.http_verify, timeout=60)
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
    """A gateway StartSyncExecution tool pinned to an Express state machine runs it and returns
    the run's SUCCEEDED status and the output the workflow computed, in the same tool call.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-connector-step-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    control = ctx.client("bedrock-agentcore-control")

    sm_name = ctx.unique_name("sim2real-xsvc-sm-")
    sm_arn = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{sm_name}"
    _, exec_role = _make_role(ctx, iam, "states.amazonaws.com", _policy(
        {"Effect": "Deny", "Action": "*", "Resource": "*"},
    ))
    _, gw_role = _make_role(ctx, iam, "bedrock-agentcore.amazonaws.com", _policy(
        {"Effect": "Allow", "Action": "states:StartSyncExecution", "Resource": sm_arn},
    ))
    assert _create_state_machine(ctx, sfn, sm_name, _DEFINITION, exec_role, "EXPRESS") == sm_arn

    gw_id, tgt_id, url, target = _open_gateway(ctx, control, gw_role, [
        {"name": "StartSyncExecution", "parameterValues": {"stateMachineArn": sm_arn}},
    ])
    creds = _signer(ctx)
    tool = f"{target}___StartSyncExecution"
    listed = {t["name"] for t in _rpc(ctx, url, creds, "tools/list", {}, 1)["tools"]}
    assert tool in listed, f"tools/list offers {sorted(listed)!r}, not {tool!r}"

    ref = ctx.unique_name("q-")
    sent = {"ref": ref, "base": 40, "extra": 2}
    result = _call_tool(ctx, url, creds, tool, {"input": json.dumps(sent)}, 2)
    assert result.get("isError") is False, f"{tool} reported an error: {result!r}"
    run_out = json.loads(result["content"][0]["text"])
    assert run_out.get("status") == "SUCCEEDED", f"the sync run did not succeed: {run_out!r}"
    assert json.loads(run_out.get("output", "null")) == {
        "ref": ref, "total": 42, "label": f"quote {ref} of 40",
    }, f"the sync run returned output {run_out.get('output')!r}, not the computed quote"
    shape = rf"arn:aws:states:{ctx.region}:{ctx.account}:express:{re.escape(sm_name)}:[^:]+:[^:]+"
    assert re.fullmatch(shape, run_out.get("executionArn", "")), (
        f"the sync run's executionArn is not an Express execution of the pinned machine: "
        f"{run_out.get('executionArn')!r}"
    )
    assert run_out.get("stateMachineArn") == sm_arn, (
        f"the sync run reports machine {run_out.get('stateMachineArn')!r}, not {sm_arn!r}"
    )

    _dismantle(control, sfn, gw_id, tgt_id, [sm_arn])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
