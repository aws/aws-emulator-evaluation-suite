"""gateway-lambda-target-context-names-its-gateway-target-and-tool."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

import urllib3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-lambda-target-context-names-its-gateway-target-and-tool"
GROUP = "gateway-lambda-target"
SERVICES = ["bedrock-agentcore", "lambda"]

_MCP_VERSION = "2025-03-26"
_REQUEST_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_HANDLER = '''
import json


def handler(event, context):
    client_context = context.client_context
    custom = getattr(client_context, "custom", None) if client_context else None
    return {"received": event, "custom": custom}
'''
_TOOLS = [
    {
        "name": "lookupShelf",
        "description": "Find the shelf that holds a catalogue item.",
        "inputSchema": {
            "type": "object",
            "properties": {"item": {"type": "string", "description": "Catalogue item code."}},
            "required": ["item"],
        },
    },
    {
        "name": "countCopies",
        "description": "Count the copies of a catalogue item.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "item": {"type": "string", "description": "Catalogue item code."},
                "branch": {"type": "string", "description": "Branch name."},
            },
            "required": ["item", "branch"],
        },
    },
]


def _wait_for(read, done, *, what, budget_s):
    """Poll ``read`` until ``done`` holds, within the check's remaining time; raise otherwise."""
    deadline = time.monotonic() + budget_s
    seen = read()
    while not done(seen):
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: still {seen!r} when the wait ran out")
        time.sleep(2)
        seen = read()
    return seen


def _budget(ctx, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 60.0))


def _gone(read, *, what, budget_s):
    """Return once ``read`` raises ResourceNotFoundException; raise if it never does in budget."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            state = read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} still present ({state!r}) after {budget_s}s")
        time.sleep(2)


def _cleanup_budget(ctx):
    left = ctx.time_left()
    return 90.0 if left is None else max(10.0, min(90.0, left - 5.0))


def _drop_target(ctx, control, gateway_id, target_id):
    try:
        control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _gone(
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id)["status"],
        what=f"gateway target {target_id}",
        budget_s=_cleanup_budget(ctx),
    )


def _drop_gateway(ctx, control, gateway_id):
    try:
        control.delete_gateway(gatewayIdentifier=gateway_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _gone(
        lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
        what=f"gateway {gateway_id}",
        budget_s=_cleanup_budget(ctx),
    )


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=2, interval_s=2.0, budget_s=30.0):
    """Delete ``name`` until consecutive reads find it absent; raise if it keeps coming back."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(interval_s)


def _make_function(ctx, iam, awslambda, logs):
    role_name = ctx.unique_name("sim2real-xsvc-ctx-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "lambda.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as bundle:
        bundle.writestr("tool.py", _HANDLER)
    name = ctx.unique_name("sim2real-xsvc-ctx-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    created = None
    for attempt in range(10):
        try:
            created = awslambda.create_function(
                FunctionName=name,
                Runtime="python3.12",
                Role=role_arn,
                Handler="tool.handler",
                Code={"ZipFile": archive.getvalue()},
                Timeout=15,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new execution role is not assumable at once; only that refusal is retried.
            message = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or "assume" not in message:
                raise
            if attempt == 9 or (ctx.time_left() or 999) < 120:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(
        _teardown(lambda: awslambda.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    state = _wait_for(
        lambda: awslambda.get_function_configuration(FunctionName=name)["State"],
        lambda s: s in ("Active", "Failed"),
        what=f"function {name} state",
        budget_s=_budget(ctx, 120.0),
    )
    assert state == "Active", f"function {name} reached State {state!r}, expected 'Active'"
    return created["FunctionArn"]


def _make_gateway_role(ctx, iam, account, function_arn):
    role_name = ctx.unique_name("sim2real-xsvc-gwr-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                        "Condition": {"StringEquals": {"aws:SourceAccount": account}},
                    }
                ],
            }
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="invoke-tool",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": function_arn}
                ],
            }
        ),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="invoke-tool"),
            "NoSuchEntity",
        )
    )
    return role_arn


def _signed_rpc(ctx, signer_client, url, rpc_id, method, params):
    """POST one SigV4-signed JSON-RPC message to the gateway's MCP endpoint; return the reply."""
    payload = json.dumps({"jsonrpc": "2.0", "id": rpc_id, "method": method, "params": params}).encode()
    headers = {
        "content-type": "application/json",
        "accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": _MCP_VERSION,
    }
    request = AWSRequest(method="POST", url=url, data=payload, headers=headers)
    credentials = signer_client._request_signer._credentials.get_frozen_credentials()
    SigV4Auth(credentials, "bedrock-agentcore", ctx.region).add_auth(request)
    dial, route_headers = ctx.endpoint_route(url)
    reply = urllib3.PoolManager().request(
        "POST", dial, body=payload, headers={**dict(request.headers.items()), **route_headers},
        retries=False,
    )
    text = reply.data.decode("utf-8", "replace")
    assert reply.status == 200, f"MCP {method} answered HTTP {reply.status}: {text[:400]!r}"
    stripped = text.strip()
    if not stripped.startswith("{"):
        frames = [ln[5:].strip() for ln in stripped.splitlines() if ln.startswith("data:")]
        assert frames, f"MCP {method} reply is neither JSON nor SSE data frames: {text[:400]!r}"
        stripped = frames[-1]
    return json.loads(stripped)


def _tool_output(reply, tool):
    assert "error" not in reply, f"tools/call {tool!r} returned a JSON-RPC error: {reply['error']!r}"
    result = reply["result"]
    assert result.get("isError") is False, f"tools/call {tool!r} reported a tool error: {result!r}"
    texts = [c["text"] for c in result.get("content", []) if c.get("type") == "text"]
    assert len(texts) == 1, f"tools/call {tool!r} returned {len(texts)} text parts: {result!r}"
    return json.loads(texts[0])


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A gateway invokes its Lambda target with the tool arguments as the event and names the
    gateway, the target, the called tool and the MCP message in the client context's custom values.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-add-target-lambda.html
    """
    iam = ctx.client("iam")
    awslambda = ctx.client("lambda")
    logs = ctx.client("logs")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    account = ctx.client("sts").get_caller_identity()["Account"]

    function_arn = _make_function(ctx, iam, awslambda, logs)
    gateway_role = _make_gateway_role(ctx, iam, account, function_arn)

    gateway = control.create_gateway(
        name=ctx.unique_name("sim2real-xsvc-ctx-"),
        roleArn=gateway_role,
        protocolType="MCP",
        authorizerType="AWS_IAM",
        tags={"sim2real": CHECK},
    )
    gateway_id = gateway["gatewayId"]
    ctx.on_cleanup(lambda: _drop_gateway(ctx, control, gateway_id))
    url = gateway["gatewayUrl"]
    assert not (bad := ctx.published_url_mismatch(url)), bad
    status = _wait_for(
        lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
        lambda s: s not in ("CREATING", "UPDATING"),
        what=f"gateway {gateway_id} status",
        budget_s=_budget(ctx, 240.0),
    )
    assert status == "READY", f"gateway {gateway_id} settled at {status!r}, expected 'READY'"

    target_name = ctx.unique_name("sim2real-tgt-")
    target_id = None
    for attempt in range(10):
        try:
            target_id = control.create_gateway_target(
                gatewayIdentifier=gateway_id,
                name=target_name,
                targetConfiguration={
                    "mcp": {"lambda": {"lambdaArn": function_arn, "toolSchema": {"inlinePayload": _TOOLS}}}
                },
                credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
            )["targetId"]
            break
        except ClientError as exc:
            # The gateway role's fresh trust policy may not be assumable yet; only that is retried.
            error = exc.response["Error"]
            if error["Code"] != "ValidationException" or "AssumeRole" not in error.get("Message", ""):
                raise
            if attempt == 9 or (ctx.time_left() or 999) < 120:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda tid=target_id: _drop_target(ctx, control, gateway_id, tid))
    target_status = _wait_for(
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id)["status"],
        lambda s: s not in ("CREATING", "UPDATING", "SYNCHRONIZING"),
        what=f"gateway target {target_id} status",
        budget_s=_budget(ctx, 240.0),
    )
    assert target_status == "READY", (
        f"gateway target {target_id} settled at {target_status!r}, expected 'READY'"
    )

    listed = _signed_rpc(ctx, data, url, 1, "tools/list", {})
    advertised = sorted(t["name"] for t in listed["result"]["tools"])
    expected_names = sorted(f"{target_name}___{t['name']}" for t in _TOOLS)
    assert advertised == expected_names, (
        f"tools/list advertised {advertised!r}, expected {expected_names!r}"
    )

    calls = [
        (41, "lookupShelf", {"item": "QA-1093"}),
        (42, "countCopies", {"item": "QA-1093", "branch": "riverside"}),
    ]
    request_ids = []
    for rpc_id, tool, arguments in calls:
        qualified = f"{target_name}___{tool}"
        output = _tool_output(
            _signed_rpc(ctx, data, url, rpc_id, "tools/call", {"name": qualified, "arguments": arguments}),
            qualified,
        )
        assert output["received"] == arguments, (
            f"the Lambda target's event for {qualified!r} was {output['received']!r}, "
            f"expected exactly the call's arguments {arguments!r}"
        )
        custom = output["custom"]
        assert isinstance(custom, dict), (
            f"the Lambda target saw no client context custom values for {qualified!r}: {custom!r}"
        )
        expected = {
            "bedrockAgentCoreGatewayId": gateway_id,
            "bedrockAgentCoreTargetId": target_id,
            "bedrockAgentCoreToolName": qualified,
            "bedrockAgentCoreMcpMessageId": str(rpc_id),
            "bedrockAgentCoreMessageVersion": "1.0",
        }
        observed = {k: custom.get(k) for k in expected}
        assert observed == expected, (
            f"client context custom values for {qualified!r} were {observed!r}, expected {expected!r}"
        )
        request_id = custom.get("bedrockAgentCoreAwsRequestId")
        assert isinstance(request_id, str) and _REQUEST_ID.fullmatch(request_id), (
            f"bedrockAgentCoreAwsRequestId for {qualified!r} is not a lowercase hyphenated UUID: "
            f"{type(request_id).__name__} of length {len(request_id) if isinstance(request_id, str) else 0}"
        )
        assert "bedrockAgentCorePropagatedHeaders" not in custom, (
            f"a target with no metadata configuration still received propagated headers: {custom!r}"
        )
        request_ids.append(request_id)
    assert len(set(request_ids)) == len(request_ids), (
        f"two tool calls carried the same bedrockAgentCoreAwsRequestId: {request_ids!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
