"""gateway-states-describe-execution-outside-role-scope-denied."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-states-describe-execution-outside-role-scope-denied"
GROUP = "connector"
SERVICES = ["bedrock-agentcore", "stepfunctions"]

_DEFINITION = {
    "StartAt": "Hold",
    "States": {"Hold": {"Type": "Pass", "End": True}},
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


def _executions_arn(ctx, sm_name):
    return f"arn:aws:states:{ctx.region}:{ctx.account}:execution:{sm_name}:*"


def _downstream_error(text):
    """(code, message, status, service, operation) of a Step Functions error the gateway relays."""
    kind, sep, detail = text.partition(" - ")
    assert (kind, sep) == ("DependencyFailedException", " - "), (
        f"the tool error is not a relayed downstream failure: {text[:300]!r}"
    )
    err = json.loads(detail)
    return (err["errorType"].rpartition("#")[2], err["errorMessage"], err["statusCode"],
            err["service"], err["operation"])


def _finished_run(ctx, sfn, sm_arn, payload):
    """Start a run as the caller and return its ARN once it has succeeded."""
    arn = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps(payload))["executionArn"]
    status, _ = _settle(lambda: sfn.describe_execution(executionArn=arn), "status", 120,
                        "execution")
    assert status == "SUCCEEDED", f"the caller's run ended {status!r}"
    return arn


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """The gateway calls Step Functions as its own service role: a caller allowed to describe any
    run cannot read one, through the gateway, that the role's policy does not cover.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-connector-step-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    control = ctx.client("bedrock-agentcore-control")

    kept_name = ctx.unique_name("sim2real-xsvc-sm-")
    other_name = ctx.unique_name("sim2real-xsvc-sm-")
    _, exec_role = _make_role(ctx, iam, "states.amazonaws.com", _policy(
        {"Effect": "Deny", "Action": "*", "Resource": "*"},
    ))
    scoped = {"Effect": "Allow", "Action": "states:DescribeExecution",
              "Resource": _executions_arn(ctx, kept_name)}
    gw_role_name, gw_role = _make_role(ctx, iam, "bedrock-agentcore.amazonaws.com",
                                       _policy(scoped))
    kept_sm = _create_state_machine(ctx, sfn, kept_name, _DEFINITION, exec_role, "STANDARD")
    other_sm = _create_state_machine(ctx, sfn, other_name, _DEFINITION, exec_role, "STANDARD")

    kept_ref = ctx.unique_name("k-")
    other_ref = ctx.unique_name("x-")
    kept_run = _finished_run(ctx, sfn, kept_sm, {"ref": kept_ref})
    other_run = _finished_run(ctx, sfn, other_sm, {"ref": other_ref})
    # The caller itself may read the run the gateway role does not cover.
    assert json.loads(sfn.describe_execution(executionArn=other_run)["input"]) == {
        "ref": other_ref,
    }, "the caller could not read its own run directly"

    gw_id, tgt_id, url, target = _open_gateway(ctx, control, gw_role, [
        {"name": "StartExecution", "parameterValues": {"stateMachineArn": kept_sm}},
        {"name": "DescribeExecution"},
    ])
    creds = _signer(ctx)
    tool = f"{target}___DescribeExecution"

    allowed = _call_tool(ctx, url, creds, tool,
                         {"executionArn": kept_run, "includedData": "ALL_DATA"}, 1)
    assert allowed.get("isError") is False, f"the covered run was refused: {allowed!r}"
    assert json.loads(json.loads(allowed["content"][0]["text"])["input"]) == {"ref": kept_ref}, (
        f"the covered run came back with the wrong input: {allowed!r}"
    )

    refused = _call_tool(ctx, url, creds, tool,
                         {"executionArn": other_run, "includedData": "ALL_DATA"}, 2)
    text = refused["content"][0]["text"]
    assert refused.get("isError") is True, f"the uncovered run was readable: {refused!r}"
    got = _downstream_error(text)
    caller = f"arn:aws:sts::{ctx.account}:assumed-role/{gw_role_name}/"
    # The session name is the gateway's own choice; everything else derives from known values.
    session = got[1].partition(caller)[2].partition(" ")[0]
    expected = (
        "AccessDeniedException",
        f"User: {caller}{session} is not authorized to perform: states:DescribeExecution on "
        f"resource: {other_run} because no identity-based policy allows the "
        "states:DescribeExecution action",
        400, "states", "DescribeExecution",
    )
    assert session and got == expected, f"the refusal carried {got!r}, expected {expected!r}"
    assert other_ref not in text, "the refusal still disclosed the run's input"

    widened = {**scoped, "Resource": [_executions_arn(ctx, kept_name),
                                      _executions_arn(ctx, other_name)]}
    iam.put_role_policy(RoleName=gw_role_name, PolicyName="inline",
                        PolicyDocument=_policy(widened))
    for attempt in range(10):
        again = _call_tool(ctx, url, creds, tool,
                           {"executionArn": other_run, "includedData": "ALL_DATA"}, 3 + attempt)
        # The widened grant reaches the gateway role only after IAM propagates it.
        if not (again.get("isError") and "AccessDeniedException" in again["content"][0]["text"]):
            break
        time.sleep(min(2 ** attempt, 20))
    assert again.get("isError") is False, f"the widened role still cannot read the run: {again!r}"
    body = json.loads(again["content"][0]["text"])
    assert (body.get("executionArn"), json.loads(body.get("input", "null"))) == (
        other_run, {"ref": other_ref},
    ), f"after widening, the run reads back as {body!r}"

    _dismantle(control, sfn, gw_id, tgt_id, [kept_sm, other_sm])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
