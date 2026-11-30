"""gateway-states-send-task-success-invalid-output-rejected-then-resumes."""
from __future__ import annotations

import json
import re
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-states-send-task-success-invalid-output-rejected-then-resumes"
GROUP = "connector"
SERVICES = ["bedrock-agentcore", "sqs", "stepfunctions"]


def _definition(queue_url):
    """A Standard workflow that hands its task token to ``queue_url`` and waits for it."""
    return {
        "StartAt": "AskAgent",
        "States": {
            "AskAgent": {
                "Type": "Task",
                "Resource": "arn:aws:states:::sqs:sendMessage.waitForTaskToken",
                "Parameters": {
                    "QueueUrl": queue_url,
                    "MessageBody": {"token.$": "$$.Task.Token", "case.$": "$.case"},
                },
                "TimeoutSeconds": 600,
                # A just-created execution role may not yet be allowed to send to the queue.
                "Retry": [{"ErrorEquals": ["States.TaskFailed"], "IntervalSeconds": 3,
                           "MaxAttempts": 6, "BackoffRate": 1.5}],
                "End": True,
            }
        },
    }

# What a tool call answers while a just-created gateway role is not yet assumable, while
# Step Functions does not yet accept its session credentials, or before its inline policy applies.
_ROLE_NOT_READY = (
    "Failed to obtain execution role credentials",
    '"errorType":"com.amazon.coral.service#UnrecognizedClientException"',
    '"errorType":"com.amazon.coral.service#AccessDeniedException"',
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
        if not (result.get("isError") and any(sign in text for sign in _ROLE_NOT_READY)):
            return result
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError(f"{tool} still refused for access after 8 attempts: {text[:300]!r}")


def _await_token(ctx, sqs, sfn, exec_arn, queue_url, case, budget_s=180.0):
    """Long-poll the queue until the workflow's message for ``case`` arrives; its task token."""
    deadline = time.monotonic() + min(budget_s, (ctx.time_left() or budget_s) - 30)
    while time.monotonic() < deadline:
        for msg in sqs.receive_message(QueueUrl=queue_url, WaitTimeSeconds=10,
                                       MaxNumberOfMessages=1).get("Messages", []):
            body = json.loads(msg["Body"])
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
            assert body.get("case") == case, f"the queue delivered a foreign message: {body!r}"
            return body["token"]
    desc = sfn.describe_execution(executionArn=exec_arn)
    raise AssertionError(
        f"no task token reached the queue within {budget_s:.0f}s; the run is "
        f"{desc['status']!r} ({desc.get('error')!r})"
    )


def _downstream_error(text):
    """(code, message, status, service, operation) of a Step Functions error the gateway relays."""
    kind, sep, detail = text.partition(" - ")
    assert (kind, sep) == ("DependencyFailedException", " - "), (
        f"the tool error is not a relayed downstream failure: {text[:300]!r}"
    )
    err = json.loads(detail)
    return (err["errorType"].rpartition("#")[2], err["errorMessage"], err["statusCode"],
            err["service"], err["operation"])


def _history_types(sfn, exec_arn):
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn)
    return [e["type"] for page in pages for e in page["events"]]


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:eventing",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A Standard workflow paused on .waitForTaskToken sends its token to a queue; the gateway's
    SendTaskSuccess refuses output that is not JSON and leaves the task open, then valid output
    resumes the run to SUCCEEDED with that output.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-connector-step-functions.html
    """
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    sfn = ctx.client("stepfunctions")
    control = ctx.client("bedrock-agentcore-control")

    queue_name = ctx.unique_name("sim2real-xsvc-q-")
    queue_url = sqs.create_queue(QueueName=queue_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    sm_name = ctx.unique_name("sim2real-xsvc-sm-")
    sm_arn = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{sm_name}"
    _, exec_role = _make_role(ctx, iam, "states.amazonaws.com", _policy(
        {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn},
    ))
    _, gw_role = _make_role(ctx, iam, "bedrock-agentcore.amazonaws.com", _policy(
        {"Effect": "Allow", "Action": "states:StartExecution", "Resource": sm_arn},
        # Task-token actions take no resource-level permission.
        {"Effect": "Allow", "Action": "states:SendTaskSuccess", "Resource": "*"},
    ))
    assert _create_state_machine(
        ctx, sfn, sm_name, _definition(queue_url), exec_role, "STANDARD") == sm_arn

    gw_id, tgt_id, url, target = _open_gateway(ctx, control, gw_role, [
        {"name": "StartExecution", "parameterValues": {"stateMachineArn": sm_arn}},
        {"name": "SendTaskSuccess"},
    ])
    creds = _signer(ctx)

    case = ctx.unique_name("c-")
    started = _call_tool(ctx, url, creds, f"{target}___StartExecution",
                         {"input": json.dumps({"case": case})}, 1)
    assert started.get("isError") is False, f"StartExecution through the gateway failed: {started!r}"
    exec_arn = json.loads(started["content"][0]["text"]).get("executionArn", "")
    shape = rf"arn:aws:states:{ctx.region}:{ctx.account}:execution:{re.escape(sm_name)}:[0-9a-f-]+"
    assert re.fullmatch(shape, exec_arn), (
        f"StartExecution through the gateway returned a malformed executionArn: {started!r}"
    )
    ctx.on_cleanup(_teardown(lambda: sfn.stop_execution(executionArn=exec_arn),
                             "ExecutionDoesNotExist"))

    token = _await_token(ctx, sqs, sfn, exec_arn, queue_url, case)
    assert isinstance(token, str) and token, (
        f"the queued message carried no task token: {type(token).__name__}"
    )
    send = f"{target}___SendTaskSuccess"

    bad_output = "{approved: yes"
    refused = _call_tool(ctx, url, creds, send, {"taskToken": token, "output": bad_output}, 2)
    assert refused.get("isError") is True, f"output that is not JSON was accepted: {refused!r}"
    got = _downstream_error(refused["content"][0]["text"])
    expected = ("InvalidOutput", f"Invalid Output: '{bad_output}' is not valid JSON.", 400,
                "states", "SendTaskSuccess")
    assert got == expected, f"the refusal carried {got!r}, expected {expected!r}"
    events = _history_types(sfn, exec_arn)
    assert "TaskSucceeded" not in events and "ExecutionSucceeded" not in events, (
        f"the refused output still completed the task: {events!r}"
    )

    good = {"approved": case}
    accepted = _call_tool(ctx, url, creds, send,
                          {"taskToken": token, "output": json.dumps(good)}, 3)
    assert accepted.get("isError") is False, f"valid output was refused: {accepted!r}"
    status, desc = _settle(lambda: sfn.describe_execution(executionArn=exec_arn), "status", 120,
                           "execution")
    assert status == "SUCCEEDED", f"the resumed run ended {status!r}: {desc.get('cause')!r}"
    assert json.loads(desc["output"]) == good, (
        f"the run's output is {desc['output']!r}, expected the agent's {good!r}"
    )
    assert _history_types(sfn, exec_arn).count("TaskSucceeded") == 1, (
        "the task did not succeed exactly once"
    )

    _dismantle(control, sfn, gw_id, tgt_id, [sm_arn])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
