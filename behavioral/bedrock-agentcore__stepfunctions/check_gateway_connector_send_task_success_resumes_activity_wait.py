"""gateway-connector-send-task-success-resumes-activity-wait."""
from __future__ import annotations

import json
import time
from urllib.parse import urlsplit

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-connector-send-task-success-resumes-activity-wait"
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
_ACTIVITY_STATE = "AwaitAgent"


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


def _definition(activity_arn):
    """One activity task, bounded by a timeout, whose result is kept beside the input."""
    return {
        "StartAt": _ACTIVITY_STATE,
        "States": {_ACTIVITY_STATE: {
            "Type": "Task", "Resource": activity_arn, "TimeoutSeconds": 600,
            "ResultPath": "$.reply", "End": True,
        }},
    }


@tags(
    "axis:happy-path",
    "cap:c3",
    "cap:c4",
    "concern:data-plane",
    "concern:e2e",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A gateway SendTaskSuccess tool, given the task token of a waiting activity task, resumes the
    Standard execution, which succeeds with the tool's output as that task's result.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-connector-step-functions.html
    """
    # GetActivityTask holds the connection for up to 60 s.
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    gw_role, gw_role_arn = _role(
        ctx, iam, "bedrock-agentcore.amazonaws.com",
        f"arn:{partition}:bedrock-agentcore:{ctx.region}:{ctx.account}:*")
    _grant(ctx, iam, gw_role, [
        {"Effect": "Allow", "Action": "states:SendTaskSuccess", "Resource": "*"}])
    _, sm_role_arn = _role(ctx, iam, "states.amazonaws.com")
    activity_arn = sfn.create_activity(
        name=ctx.unique_name("sim2real-xsvc-"), tags=[{"key": "sim2real", "value": CHECK}],
    )["activityArn"]
    ctx.on_cleanup(lambda: _gone(lambda: sfn.delete_activity(activityArn=activity_arn),
                                 "ActivityDoesNotExist"))
    sm_arn, _ = _state_machine(ctx, sfn, sm_role_arn, _definition(activity_arn))
    gid, gateway_url = _gateway(ctx, control, gw_role_arn)
    target = "callback"
    _target(ctx, control, gid, target, configurations=[
        {"name": "DescribeStateMachine", "parameterValues": {"stateMachineArn": sm_arn}},
        {"name": "SendTaskSuccess"},
    ])
    mcp = _Mcp(ctx, agentcore, gateway_url)

    case = ctx.unique_name("c-")
    exec_arn = sfn.start_execution(
        stateMachineArn=sm_arn, input=json.dumps({"case": case}))["executionArn"]
    task = {}
    for _ in range(3):
        task = sfn.get_activity_task(activityArn=activity_arn, workerName="agent")
        if task.get("taskToken"):
            break
    assert task.get("taskToken"), "the activity handed out no task for the waiting execution"
    assert json.loads(task["input"]) == {"case": case}, f"activity task input {task['input']!r}"

    reply = {"approved": True, "case": case}
    result = mcp.tool(f"{target}___SendTaskSuccess",
                            {"taskToken": task["taskToken"], "output": json.dumps(reply)})
    assert result.get("isError") is not True, f"SendTaskSuccess tool reported an error: {result!r}"

    done = _wait_for(lambda: sfn.describe_execution(executionArn=exec_arn),
                     lambda d: d["status"] != "RUNNING", what="execution status")
    assert done["status"] == "SUCCEEDED", f"execution ended {done['status']!r}, expected SUCCEEDED"
    assert json.loads(done["output"]) == {"case": case, "reply": reply}, (
        f"execution output {done['output']!r}, expected the tool's output under reply")
    events = [e for page in sfn.get_paginator("get_execution_history").paginate(
        executionArn=exec_arn) for e in page["events"]]
    finished = [e["activitySucceededEventDetails"] for e in events
                if e["type"] == "ActivitySucceeded"]
    assert len(finished) == 1 and json.loads(finished[0]["output"]) == reply, (
        f"history should hold one ActivitySucceeded carrying the tool's output; got {finished!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
