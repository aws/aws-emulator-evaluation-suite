"""states-connector-start-execution-without-role-permission-denied."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "states-connector-start-execution-without-role-permission-denied"
GROUP = "gateway-connector"
SERVICES = ["bedrock-agentcore", "stepfunctions"]

_PROVISION_BUDGET_S = 600
_MCP_VERSION = "2025-03-26"
_PROPAGATING = (
    "Failed to obtain execution role credentials",
    "The security token included in the request is invalid.",
)
_TARGET = "ops"

_DEFINITION = {"StartAt": "Done", "States": {"Done": {"Type": "Pass", "End": True}}}


@tags(
    "axis:rejection",
    "cap:c3",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """The connector calls Step Functions as the gateway service role: StartExecution is denied and
    starts nothing until the role allows it on the state machine ARN, then the same call runs.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-connector-step-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    control = ctx.client("bedrock-agentcore-control")
    run_tag = ctx.unique_name("")

    sm_name = f"sim2real-xsvc-sm-{run_tag}"
    sm_arn = _make_state_machine(ctx, iam, sfn, run_tag, _DEFINITION)
    executions = sm_arn.replace(":stateMachine:", ":execution:") + ":*"
    # StartExecution is granted on the execution ARNs only, which is not the resource it acts on.
    narrow = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "states:DescribeStateMachine", "Resource": sm_arn},
            {"Effect": "Allow", "Action": "states:StartExecution", "Resource": executions},
        ],
    }
    role_arn = _make_gateway_role(ctx, iam, run_tag, narrow)
    role_name = role_arn.rsplit("/", 1)[-1]
    gateway_id, url = _make_gateway(ctx, control, run_tag, role_arn)
    _make_target(
        ctx,
        control,
        gateway_id,
        _TARGET,
        [
            {"name": op, "parameterValues": {"stateMachineArn": sm_arn}}
            for op in ("DescribeStateMachine", "StartExecution")
        ],
    )

    signer = _Signer(ctx, url)
    described = signer.tool(f"{_TARGET}___DescribeStateMachine", {})
    assert described.get("isError") is False, f"DescribeStateMachine through the gateway failed: {described!r}"
    machine = json.loads(described["content"][0]["text"])
    assert (machine["name"], machine["stateMachineArn"]) == (sm_name, sm_arn), (
        f"the role-backed DescribeStateMachine answered for {machine.get('stateMachineArn')!r}"
    )

    start = f"{_TARGET}___StartExecution"
    denied = signer.tool(start, {"input": "{}"})
    assert denied.get("isError") is True, f"StartExecution ran without permission: {denied!r}"
    text = denied["content"][0]["text"]
    prefix = "DependencyFailedException - "
    assert text.startswith(prefix), f"the unpermitted StartExecution was refused as {text!r}"
    detail = json.loads(text[len(prefix):])
    error_type = detail.pop("errorType", "")
    message = detail.pop("errorMessage", "")
    assert error_type.rsplit("#", 1)[-1] == "AccessDeniedException", (
        f"the unpermitted StartExecution was refused as {error_type!r}"
    )
    assert detail == {"statusCode": 400, "service": "states", "operation": "StartExecution"}, (
        f"the unpermitted StartExecution refusal carried {detail!r}"
    )
    # The denial names the action, the state machine and the gateway's role session.
    missing = [part for part in ("states:StartExecution", sm_arn, role_name) if part not in message]
    assert not missing, f"the denial message omits {missing!r}: {message!r}"

    allowed = json.loads(json.dumps(narrow))
    allowed["Statement"][1]["Resource"] = sm_arn
    iam.put_role_policy(RoleName=role_name, PolicyName="connector", PolicyDocument=json.dumps(allowed))
    for attempt in range(8):
        result = signer.tool(start, {"input": "{}"})
        # The widened policy reaches the gateway's role session only after IAM propagates it.
        if not (result.get("isError") and "AccessDeniedException" in result["content"][0]["text"]):
            break
        time.sleep(min(2 * 2**attempt, 20))
    assert result.get("isError") is False, f"StartExecution stayed refused once allowed: {result!r}"
    execution_arn = json.loads(result["content"][0]["text"])["executionArn"]
    assert execution_arn.startswith(executions[:-1]), (
        f"the permitted call started {execution_arn!r}, not an execution of the pinned state machine"
    )
    final = _until(
        lambda: sfn.describe_execution(executionArn=execution_arn),
        lambda d: d["status"] != "RUNNING",
        what=f"execution {execution_arn} to finish",
        budget_s=min(120.0, ctx.time_left() or 120.0),
    )
    assert final["status"] == "SUCCEEDED", f"the permitted execution ended {final['status']!r}"
    # Read once the permitted run is seen to land: the denied call must have started nothing.
    runs = _until(
        lambda: _runs(sfn, sm_arn),
        lambda arns: execution_arn in arns,
        what="the permitted execution to be listed",
        budget_s=min(60.0, ctx.time_left() or 60.0),
    )
    assert runs == [execution_arn], (
        f"the state machine lists {len(runs)} executions, expected only the permitted call"
    )


def _runs(sfn, sm_arn):
    return [
        e["executionArn"]
        for page in sfn.get_paginator("list_executions").paginate(stateMachineArn=sm_arn)
        for e in page["executions"]
    ]


class _Signer:
    """Sends SigV4-signed MCP JSON-RPC requests to one gateway URL as the check's principal."""

    def __init__(self, ctx, url):
        creds = ctx.client("bedrock-agentcore")._request_signer._credentials
        self._creds = creds.get_frozen_credentials()
        self._ctx = ctx
        self._url = url
        self._seq = 0

    def call(self, method, params):
        self._seq += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self._seq, "method": method, "params": params})
        request = AWSRequest(
            method="POST",
            url=self._url,
            data=body.encode(),
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": _MCP_VERSION,
            },
        )
        SigV4Auth(self._creds, "bedrock-agentcore", self._ctx.region).add_auth(request)
        dial, extra = self._ctx.endpoint_route(self._url)
        prepared = urllib.request.Request(
            dial, data=body.encode(), headers={**dict(request.headers.items()), **extra}, method="POST"
        )
        try:
            with urllib.request.urlopen(prepared, timeout=60, context=_tls(self._ctx)) as resp:
                status, text = resp.status, resp.read().decode()
        except urllib.error.HTTPError as exc:
            status, text = exc.code, exc.read().decode("utf-8", "replace")
        assert status == 200, f"MCP {method} answered HTTP {status}: {text[:300]!r}"
        return _jsonrpc(text, method)

    def tool(self, tool, arguments):
        """A tools/call result, waiting out the gateway role's IAM propagation."""
        for attempt in range(8):
            result = self.call("tools/call", {"name": tool, "arguments": arguments})["result"]
            text = result["content"][0]["text"] if result.get("content") else ""
            # A role created moments ago is not yet assumable, nor its session accepted, by the
            # gateway and Step Functions; no API reports when IAM has propagated it.
            settling = any(marker in text for marker in _PROPAGATING)
            if not (result.get("isError") and settling) or attempt == 7:
                return result
            time.sleep(min(2 * 2**attempt, 20))


def _tls(ctx):
    """An SSL context honouring ctx.http_verify: True, False or a trust bundle path."""
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _jsonrpc(text, method):
    """The JSON-RPC message in a plain JSON body or in the last SSE data frame."""
    text = text.strip()
    if text.startswith("{"):
        return json.loads(text)
    frames = [ln[5:].strip() for ln in text.splitlines() if ln.startswith("data:")]
    assert frames, f"MCP {method} answered neither JSON nor SSE: {text[:300]!r}"
    return json.loads(frames[-1])


def _gone(fn, *codes):
    """Run a delete; only the named not-found codes count as already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _until(read, done, *, what, budget_s, pause_s=2.0):
    """Read until ``done`` holds; raise naming the last read when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {seen!r}")
        time.sleep(pause_s)


def _absent(read, code):
    """True once ``read`` raises ``code``."""
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == code:
            return True
        raise
    return False


def _make_state_machine(ctx, iam, sfn, label, definition, kind="STANDARD"):
    role = f"sim2real-xsvc-sm-{label}"
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "states.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    for attempt in range(10):
        try:
            sm_arn = sfn.create_state_machine(
                name=f"sim2real-xsvc-sm-{label}",
                definition=json.dumps(definition),
                roleArn=arn,
                type=kind,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Step Functions until IAM has propagated it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2**attempt, 10))
    ctx.on_cleanup(lambda: _drop_state_machine(ctx, sfn, sm_arn))
    return sm_arn


def _drop_state_machine(ctx, sfn, sm_arn):
    """Delete the state machine and wait until it is gone, so its role outlives the delete."""
    _gone(lambda: sfn.delete_state_machine(stateMachineArn=sm_arn), "StateMachineDoesNotExist")
    _until(
        lambda: _absent(
            lambda: sfn.describe_state_machine(stateMachineArn=sm_arn), "StateMachineDoesNotExist"
        ),
        bool,
        what=f"state machine {sm_arn} to be deleted",
        budget_s=min(300.0, ctx.time_left() or 300.0),
    )


def _make_gateway_role(ctx, iam, run_tag, policy):
    role = f"sim2real-xsvc-gw-{run_tag}"
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="connector", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        lambda: _gone(
            lambda: iam.delete_role_policy(RoleName=role, PolicyName="connector"), "NoSuchEntity"
        )
    )
    return arn


def _make_gateway(ctx, control, run_tag, role_arn):
    made = control.create_gateway(
        name=f"sim2real-xsvc-{run_tag}",
        roleArn=role_arn,
        protocolType="MCP",
        authorizerType="AWS_IAM",
        tags={"sim2real": CHECK},
    )
    gateway_id = made["gatewayId"]
    ctx.on_cleanup(lambda: _drop_gateway(ctx, control, gateway_id))
    url = made.get("gatewayUrl")
    assert url, f"CreateGateway published no gatewayUrl: {made.get('status')!r}"
    assert not (bad := ctx.published_url_mismatch(url)), bad
    ready = _until(
        lambda: control.get_gateway(gatewayIdentifier=gateway_id),
        lambda g: g["status"] not in ("CREATING", "UPDATING"),
        what=f"gateway {gateway_id} to settle",
        budget_s=min(_PROVISION_BUDGET_S, ctx.time_left() or _PROVISION_BUDGET_S),
    )
    assert ready["status"] == "READY", (
        f"gateway settled {ready['status']!r}: {ready.get('statusReasons')!r}"
    )
    return gateway_id, url


def _make_target(ctx, control, gateway_id, name, configurations):
    made = control.create_gateway_target(
        gatewayIdentifier=gateway_id,
        name=name,
        targetConfiguration={
            "mcp": {"connector": {"source": {"connectorId": "states"}, "configurations": configurations}}
        },
        credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
    )
    target_id = made["targetId"]
    ctx.on_cleanup(lambda: _drop_target(ctx, control, gateway_id, target_id))
    ready = _until(
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        lambda t: t["status"] not in ("CREATING", "UPDATING", "SYNCHRONIZING"),
        what=f"target {target_id} to settle",
        budget_s=min(_PROVISION_BUDGET_S, ctx.time_left() or _PROVISION_BUDGET_S),
    )
    assert ready["status"] == "READY", (
        f"connector target settled {ready['status']!r}: {ready.get('statusReasons')!r}"
    )
    return target_id


def _drop_target(ctx, control, gateway_id, target_id):
    _gone(
        lambda: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        "ResourceNotFoundException",
    )
    _until(
        lambda: _absent(
            lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
            "ResourceNotFoundException",
        ),
        bool,
        what=f"target {target_id} to be deleted",
        budget_s=min(300.0, ctx.time_left() or 300.0),
    )


def _drop_gateway(ctx, control, gateway_id):
    _gone(lambda: control.delete_gateway(gatewayIdentifier=gateway_id), "ResourceNotFoundException")
    _until(
        lambda: _absent(lambda: control.get_gateway(gatewayIdentifier=gateway_id), "ResourceNotFoundException"),
        bool,
        what=f"gateway {gateway_id} to be deleted",
        budget_s=min(300.0, ctx.time_left() or 300.0),
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
