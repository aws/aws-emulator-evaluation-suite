"""gateway-connector-target-rejects-an-operation-outside-the-connector."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-connector-target-rejects-an-operation-outside-the-connector"
GROUP = "connector-target"
SERVICES = ["bedrock-agentcore", "stepfunctions"]

_MCP_VERSION = "2025-03-26"
_TARGET = "ops"
_FOREIGN = "UpdateStateMachine"
_DEFINITION = {"StartAt": "Mark", "States": {"Mark": {"Type": "Pass", "Result": "ok", "End": True}}}


def _refusal(fn):
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, *, budget_s, what):
    """Read until ``done`` holds, backing off from 2 s; raise with the last value on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not reached within {budget_s:.0f}s, last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _make_role(ctx, iam, principal, policy):
    name = ctx.unique_name("sim2real-xsvc-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": principal},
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
    if policy is not None:
        iam.put_role_policy(RoleName=name, PolicyName="grant", PolicyDocument=json.dumps(policy))
        ctx.on_cleanup(
            _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="grant"), "NoSuchEntity")
        )
    return arn


def _remove_state_machine(sfn, arn):
    """Delete the state machine and wait until a describe no longer finds it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 240
    pause = 2.0
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"state machine {arn} still present 240s after its delete")
        time.sleep(pause)
        pause = min(pause * 1.6, 20.0)


def _make_state_machine(ctx, sfn, role_arn, definition, kind):
    name = ctx.unique_name("sim2real-xsvc-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name,
                definition=json.dumps(definition),
                roleArn=role_arn,
                type=kind,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created execution role is not assumable at once (IAM propagation).
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 * 2**attempt, 15))
    ctx.on_cleanup(_teardown(lambda: _remove_state_machine(sfn, arn), "StateMachineDoesNotExist"))
    return name, arn


def _gone(read):
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _remove_gateway(control, gateway_id):
    """Delete each target and wait for it to vanish, then the gateway, then wait for that."""
    if _gone(lambda: control.get_gateway(gatewayIdentifier=gateway_id)):
        return
    pages = control.get_paginator("list_gateway_targets").paginate(gatewayIdentifier=gateway_id)
    for target_id in [t["targetId"] for page in pages for t in page["items"]]:
        control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id)
        _wait_for(
            lambda tid=target_id: _gone(
                lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=tid)
            ),
            bool,
            budget_s=180,
            what=f"gateway target {target_id} deleted",
        )
    control.delete_gateway(gatewayIdentifier=gateway_id)
    _wait_for(
        lambda: _gone(lambda: control.get_gateway(gatewayIdentifier=gateway_id)),
        bool,
        budget_s=300,
        what=f"gateway {gateway_id} deleted",
    )


def _settled(read, ready, failed):
    """The status ``read`` returns; a failure status raises at once with the whole record."""
    record = read()
    if record["status"] in failed:
        raise AssertionError(f"expected {ready}, got {record['status']}: {record.get('statusReasons')!r}")
    return record["status"]


def _make_gateway(ctx, control, role_arn):
    created = control.create_gateway(
        name=ctx.unique_name("sim2real-xsvc-"),
        roleArn=role_arn,
        protocolType="MCP",
        authorizerType="AWS_IAM",
        tags={"sim2real": CHECK},
    )
    gateway_id = created["gatewayId"]
    ctx.on_cleanup(lambda: _remove_gateway(control, gateway_id))
    _wait_for(
        lambda: _settled(lambda: control.get_gateway(gatewayIdentifier=gateway_id), "READY", ("FAILED",)),
        lambda s: s == "READY",
        budget_s=420,
        what="gateway READY",
    )
    return gateway_id, created["gatewayUrl"]


def _add_connector_target(control, gateway_id, configurations):
    request = {
        "gatewayIdentifier": gateway_id,
        "name": _TARGET,
        "targetConfiguration": {
            "mcp": {"connector": {"source": {"connectorId": "states"}, "configurations": configurations}}
        },
        "credentialProviderConfigurations": [{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
    }
    for attempt in range(8):
        try:
            target_id = control.create_gateway_target(**request)["targetId"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # The gateway role's trust policy may not be visible to AgentCore yet.
            if err["Code"] != "ValidationException" or "role" not in err["Message"].lower() or attempt == 7:
                raise
            time.sleep(min(2 * 2**attempt, 15))
    failed = ("FAILED", "UPDATE_UNSUCCESSFUL", "SYNCHRONIZE_UNSUCCESSFUL")
    _wait_for(
        lambda: _settled(
            lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
            "READY",
            failed,
        ),
        lambda s: s == "READY",
        budget_s=300,
        what="connector target READY",
    )


def _mcp_url(ctx, gateway_url):
    url = ctx.endpoint_url(gateway_url).rstrip("/")
    return url if url.endswith("/mcp") else url + "/mcp"


def _rpc(ctx, url, method, params):
    """One SigV4-signed JSON-RPC request to the gateway, returning the decoded reply."""
    raw = ctx.client("bedrock-agentcore")._request_signer._credentials
    creds = raw.get_frozen_credentials()
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": _MCP_VERSION,
    }
    signed = AWSRequest(method="POST", url=url, data=body, headers=headers)
    SigV4Auth(creds, "bedrock-agentcore", ctx.region).add_auth(signed)
    resp = requests.post(url, data=body, headers=dict(signed.headers.items()), verify=ctx.http_verify, timeout=90)
    assert resp.status_code == 200, f"MCP {method} answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    text = resp.text.strip()
    if not text.startswith("{"):
        frames = [line[5:].strip() for line in text.splitlines() if line.startswith("data:")]
        assert frames, f"MCP {method} reply is neither JSON nor SSE data: {text[:300]!r}"
        text = frames[-1]
    return json.loads(text)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A Step Functions connector target naming an operation the connector does not expose is refused
    at create and leaves no target; the same target with an exposed operation is served as a tool.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-connector-step-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    control = ctx.client("bedrock-agentcore-control")

    machine_role = _make_role(ctx, iam, "states.amazonaws.com", None)
    _, machine_arn = _make_state_machine(ctx, sfn, machine_role, _DEFINITION, "STANDARD")
    gateway_role = _make_role(
        ctx,
        iam,
        "bedrock-agentcore.amazonaws.com",
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "states:DescribeStateMachine", "Resource": machine_arn}],
        },
    )
    gateway_id, gateway_url = _make_gateway(ctx, control, gateway_role)

    pinned = {"parameterValues": {"stateMachineArn": machine_arn}}
    code, message = _refusal(
        lambda: control.create_gateway_target(
            gatewayIdentifier=gateway_id,
            name=_TARGET,
            targetConfiguration={
                "mcp": {
                    "connector": {
                        "source": {"connectorId": "states"},
                        "configurations": [{"name": _FOREIGN, **pinned}],
                    }
                }
            },
            credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
        )
    )
    expected = f"Connector target validation failed: Configuration '{_FOREIGN}': not found in connector."
    assert (code, message) == ("ValidationException", expected), f"refusal answered {(code, message)!r}"
    names = [t["name"] for page in control.get_paginator("list_gateway_targets").paginate(
        gatewayIdentifier=gateway_id) for t in page["items"]]
    assert names == [], f"the refused create still left {len(names)} target(s)"

    _add_connector_target(control, gateway_id, [{"name": "DescribeStateMachine", **pinned}])
    listed = _rpc(ctx, _mcp_url(ctx, gateway_url), "tools/list", {})
    offered = sorted(t["name"] for t in listed["result"]["tools"] if t["name"].startswith(f"{_TARGET}___"))
    assert offered == [f"{_TARGET}___DescribeStateMachine"], f"target tools {offered!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
