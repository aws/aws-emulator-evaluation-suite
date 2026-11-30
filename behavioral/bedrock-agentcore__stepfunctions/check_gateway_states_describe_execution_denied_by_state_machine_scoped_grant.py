"""gateway-states-describe-execution-denied-by-state-machine-scoped-grant."""
from __future__ import annotations

import json
import time
import urllib.parse

import urllib3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-states-describe-execution-denied-by-state-machine-scoped-grant"
GROUP = "gateway-connector"
SERVICES = ["bedrock-agentcore", "stepfunctions"]

_ECHO = {"StartAt": "Echo", "States": {"Echo": {"Type": "Pass", "End": True}}}


def _executions_of(machine_arn):
    """The IAM resource pattern covering every execution of one state machine."""
    prefix, name = machine_arn.rsplit(":stateMachine:", 1)
    return f"{prefix}:execution:{name}:*"


def _finished(ctx, sfn, machine_arn):
    """Start one execution directly and wait for it to leave RUNNING."""
    arn = sfn.start_execution(stateMachineArn=machine_arn, input='{"probe": 1}')["executionArn"]
    status = _until(lambda: sfn.describe_execution(executionArn=arn)["status"],
                    lambda s: s != "RUNNING", what=f"execution of {machine_arn} finishing",
                    budget_s=_budget(ctx, 60.0))
    assert status == "SUCCEEDED", f"the direct execution ended {status!r}"
    return arn

# Gateway MCP sessions negotiate this revision; the gateway's default supportedVersions refuses
# newer ones.
_MCP_REVISION = "2025-03-26"
_SETTLED_GATEWAY = ("READY", "FAILED", "UPDATE_UNSUCCESSFUL")
_SETTLED_TARGET = ("READY", "FAILED", "UPDATE_UNSUCCESSFUL", "SYNCHRONIZE_UNSUCCESSFUL")
# How the gateway reports a service role it cannot use yet: no credentials for it, or
# credentials Step Functions does not recognise yet.
_ROLE_NOT_READY = ("Failed to obtain execution role credentials",
                   "#UnrecognizedClientException")
_BUSY = ("CREATING", "UPDATING", "DELETING", "SYNCHRONIZING")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """DescribeExecution through the gateway is authorized on the execution ARN: a grant on the
    state machine ARN is refused, and adding the execution grant lets the same call through.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-add-target-api-target-config.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    control = ctx.client("bedrock-agentcore-control")

    sfn_role = _sfn_role(ctx, iam)
    granted_arn = _state_machine(ctx, sfn, sfn_role, "granted", "STANDARD", _ECHO)
    scoped_arn = _state_machine(ctx, sfn, sfn_role, "scoped", "STANDARD", _ECHO)
    granted_stmt = {"Sid": "ExecutionsOfGranted", "Effect": "Allow",
                    "Action": "states:DescribeExecution",
                    "Resource": _executions_of(granted_arn)}
    # The wrong resource type: the state machine itself, not its executions.
    machine_stmt = {"Sid": "MachineOfScoped", "Effect": "Allow",
                    "Action": "states:DescribeExecution", "Resource": scoped_arn}
    role_name, role_arn = _gateway_role(ctx, iam, [granted_stmt, machine_stmt])
    gateway_id, url = _gateway(ctx, control, role_arn)
    _connector_target(ctx, control, gateway_id, "runlookup", [
        {"name": "DescribeStateMachine", "parameterValues": {"stateMachineArn": scoped_arn}},
        {"name": "DescribeExecution"},
    ])
    creds = _signer(ctx)
    tool = "runlookup___DescribeExecution"

    granted_run = _finished(ctx, sfn, granted_arn)
    scoped_run = _finished(ctx, sfn, scoped_arn)

    allowed = _call(ctx, url, creds, tool, {"executionArn": granted_run})
    assert "result" in allowed and allowed["result"].get("isError") is False, (
        f"DescribeExecution under the execution-ARN grant failed: {allowed!r}"
    )
    seen = json.loads(_text(allowed["result"]))
    assert (seen["executionArn"], seen["status"]) == (granted_run, "SUCCEEDED"), (
        f"the tool described {seen.get('executionArn')!r} as {seen.get('status')!r}"
    )

    denied = _call(ctx, url, creds, tool, {"executionArn": scoped_run})
    assert "result" in denied and denied["result"].get("isError") is True, (
        f"DescribeExecution with only a state-machine-ARN grant was not refused: {denied!r}"
    )
    prefix, _, detail = _text(denied["result"]).partition(" - ")
    assert prefix == "DependencyFailedException", (
        f"the refusal is {_text(denied['result'])!r}"
    )
    upstream = json.loads(detail)
    assert upstream["errorType"].rsplit("#", 1)[-1] == "AccessDeniedException", (
        f"the refusal carries Step Functions error {upstream.get('errorType')!r}"
    )
    message = upstream["errorMessage"]
    assert "states:DescribeExecution" in message and scoped_run in message, (
        f"the denial {message!r} does not name states:DescribeExecution on {scoped_run!r}"
    )
    assert (upstream["service"], upstream["operation"]) == ("states", "DescribeExecution"), (
        f"the refusal names {upstream.get('service')!r} {upstream.get('operation')!r}"
    )

    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="states-connector",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            granted_stmt, machine_stmt,
            {"Sid": "ExecutionsOfScoped", "Effect": "Allow",
             "Action": "states:DescribeExecution", "Resource": _executions_of(scoped_arn)},
        ]}),
    )

    def described():
        reply = _call(ctx, url, creds, tool, {"executionArn": scoped_run})
        return reply.get("result") or {}

    # The widened inline policy takes effect after IAM propagation, which has no signal.
    result = _until(described, lambda r: r.get("isError") is False,
                    what="DescribeExecution after granting the execution ARN",
                    budget_s=_budget(ctx, 90.0), pause_s=10.0)
    now = json.loads(_text(result))
    assert (now["executionArn"], now["stateMachineArn"], now["status"]) == (
        scoped_run, scoped_arn, "SUCCEEDED"), (
        f"after the grant the tool described {now!r}"
    )


def _until(read, ok, *, what, budget_s, pause_s=2.0):
    """Re-read until ``ok(value)`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget_s:.0f}s")
        time.sleep(pause_s)


def _budget(ctx, want_s):
    """``want_s``, cut down to what the runner still allows this check."""
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 30.0))


def _sfn_role(ctx, iam):
    """An execution role Step Functions can assume; Pass-only workflows need no permissions."""
    name = ctx.unique_name("sim2real-xsvc-sfnrole-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _state_machine(ctx, sfn, role_arn, label, kind, definition):
    """Create a workflow of ``kind``, retrying only while its new role is not yet assumable."""
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")[:80]

    def attempt():
        try:
            return sfn.create_state_machine(
                name=name,
                definition=json.dumps(definition),
                roleArn=role_arn,
                type=kind,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "AccessDeniedException":
                return None
            raise

    arn = _until(attempt, bool, what=f"CreateStateMachine {name} with a fresh role",
                 budget_s=_budget(ctx, 60.0), pause_s=3.0)
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                             "StateMachineDoesNotExist"))
    return arn


def _gateway_role(ctx, iam, statements):
    """The gateway's service role, trusted by AgentCore in this account, with ``statements``."""
    name = ctx.unique_name("sim2real-xsvc-gwrole-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name,
        PolicyName="states-connector",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="states-connector"),
        "NoSuchEntity",
    ))
    return name, arn


def _gateway(ctx, control, role_arn):
    """An IAM-authorized MCP gateway; returns its id and the URL of its MCP surface."""
    name = ctx.unique_name("sim2real-xsvc-gw-").replace("_", "-")[:48].rstrip("-")
    made = control.create_gateway(
        name=name,
        roleArn=role_arn,
        protocolType="MCP",
        authorizerType="AWS_IAM",
        tags={"sim2real": CHECK},
    )
    gateway_id = made["gatewayId"]
    ctx.on_cleanup(lambda: _drop_gateway(ctx, control, gateway_id))
    url = made.get("gatewayUrl")
    assert url, f"CreateGateway published no gatewayUrl: {sorted(made)!r}"
    assert not (why := ctx.published_url_mismatch(url)), why
    status = _until(
        lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
        lambda s: s in _SETTLED_GATEWAY,
        what=f"gateway {gateway_id} leaving CREATING",
        budget_s=_budget(ctx, 180.0),
        pause_s=2.0,
    )
    assert status == "READY", (
        f"gateway settled at {status!r}, expected 'READY': "
        f"{control.get_gateway(gatewayIdentifier=gateway_id).get('statusReasons')!r}"
    )
    endpoint = ctx.endpoint_url(url).rstrip("/")
    # The published URL names the MCP surface itself; a bare host serves it at /mcp.
    if not urllib.parse.urlsplit(endpoint).path:
        endpoint += "/mcp"
    return gateway_id, endpoint


def _connector_target(ctx, control, gateway_id, name, configurations):
    """A Step Functions connector target exposing ``configurations``, settled to READY."""
    request = {
        "gatewayIdentifier": gateway_id,
        "name": name,
        "targetConfiguration": {"mcp": {"connector": {
            "source": {"connectorId": "states"},
            "configurations": configurations,
        }}},
        "credentialProviderConfigurations": [{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
    }

    def attempt():
        try:
            return control.create_gateway_target(**request)["targetId"]
        except ClientError as exc:
            err = exc.response["Error"]
            # The gateway re-checks that it can assume its role; a trust policy only seconds
            # old may not be visible to it yet.
            if err["Code"] == "ValidationException" and "AssumeRole" in err.get("Message", ""):
                return None
            raise

    target_id = _until(attempt, bool, what=f"CreateGatewayTarget {name}",
                       budget_s=_budget(ctx, 90.0), pause_s=5.0)
    status = _until(
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id,
                                           targetId=target_id)["status"],
        lambda s: s in _SETTLED_TARGET,
        what=f"target {name} leaving CREATING",
        budget_s=_budget(ctx, 180.0),
        pause_s=2.0,
    )
    assert status == "READY", (
        f"target {name} settled at {status!r}, expected 'READY': "
        f"{control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id).get('statusReasons')!r}"
    )
    return target_id


def _drop_until_gone(read_status, delete, what):
    """Delete once the resource is out of a busy status, then wait for its not-found."""
    deadline = time.monotonic() + 240.0
    while True:
        try:
            status = read_status()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status not in _BUSY:
            try:
                delete()
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} still present ({status!r}) after 240s of deleting")
        time.sleep(2.0)


def _drop_gateway(ctx, control, gateway_id):
    """Every target first, since a gateway with targets cannot be deleted, then the gateway."""
    try:
        pages = control.get_paginator("list_gateway_targets").paginate(
            gatewayIdentifier=gateway_id)
        targets = [t["targetId"] for page in pages for t in page["items"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for target_id in targets:
        _drop_until_gone(
            lambda t=target_id: control.get_gateway_target(
                gatewayIdentifier=gateway_id, targetId=t)["status"],
            lambda t=target_id: control.delete_gateway_target(
                gatewayIdentifier=gateway_id, targetId=t),
            f"gateway target {target_id}",
        )
    _drop_until_gone(
        lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
        lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
        f"gateway {gateway_id}",
    )


def _teardown(undo, *gone_codes):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _signer(ctx):
    """Frozen credentials of the check's own principal, for signing the MCP POSTs."""
    creds = ctx.client("bedrock-agentcore")._request_signer._credentials
    return creds.get_frozen_credentials()


def _rpc(ctx, url, creds, method, params, *, call_id=1):
    """One SigV4-signed JSON-RPC request to the gateway's MCP surface; the parsed reply."""
    body = json.dumps({"jsonrpc": "2.0", "id": call_id, "method": method,
                       "params": params}).encode()
    request = AWSRequest(method="POST", url=url, data=body, headers={
        "content-type": "application/json",
        "accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": _MCP_REVISION,
    })
    SigV4Auth(creds, "bedrock-agentcore", ctx.region).add_auth(request)
    verify = ctx.http_verify
    pool = urllib3.PoolManager(
        cert_reqs="CERT_NONE" if verify is False else "CERT_REQUIRED",
        **({"ca_certs": verify} if isinstance(verify, str) else {}),
    )
    reply = pool.request("POST", url, body=body, headers=dict(request.headers.items()),
                         retries=False, timeout=60.0)
    text = reply.data.decode("utf-8", "replace")
    assert reply.status == 200, f"MCP {method} answered HTTP {reply.status}: {text[:400]!r}"
    text = text.strip()
    if not text.startswith("{"):
        frames = [ln[5:].strip() for ln in text.splitlines() if ln.startswith("data:")]
        assert frames, f"MCP {method} reply is neither JSON nor SSE data: {text[:400]!r}"
        text = frames[-1]
    return json.loads(text)


def _call(ctx, url, creds, tool, arguments):
    """A tools/call, repeated while the gateway cannot yet assume its new role.

    IAM exposes no signal that a fresh role is usable, so the gateway's two answers for a role
    not usable yet are the only ones retried, a bounded number of times.
    """
    params = {"name": tool, "arguments": arguments}
    reply = _rpc(ctx, url, creds, "tools/call", params, call_id=2)
    for attempt in range(8):
        result = reply.get("result") or {}
        blocks = result.get("content") or [{}]
        text = str(blocks[0].get("text"))
        if not (result.get("isError") and any(sign in text for sign in _ROLE_NOT_READY)):
            return reply
        time.sleep(min(2.0 * 2 ** attempt, 20.0))
        reply = _rpc(ctx, url, creds, "tools/call", params, call_id=2)
    return reply


def _text(result):
    """The single text block of a tool result."""
    blocks = result["content"]
    assert [b["type"] for b in blocks] == ["text"], (
        f"tool result carries {[b.get('type') for b in blocks]!r}, expected one text block"
    )
    return blocks[0]["text"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
