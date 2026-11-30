"""gateway-lambda-target-context-carries-message-version."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile
from urllib.parse import urlsplit

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-lambda-target-context-carries-message-version"
GROUP = "server-side"
SERVICES = ["bedrock-agentcore", "lambda"]

_RUNTIME = "python3.12"
# The id patterns the CreateGateway and CreateGatewayTarget output members declare.
_GATEWAY_ID = re.compile(r"([0-9a-z][-]?){1,100}-[0-9a-z]{10}")
_TARGET_ID = re.compile(r"[0-9a-zA-Z]{10}")
_MCP_VERSION = "2025-03-26"
_TOOL = "describe_call"
# The tool hands back the event it got and the gateway's client-context metadata.
_TOOL_SOURCE = '''
def handler(event, context):
    cc = getattr(context, "client_context", None)
    custom = dict(getattr(cc, "custom", None) or {})
    return {"event": event, "custom": custom}
'''


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """An MCP tools/call through a gateway invokes its Lambda target with the tool arguments as the
    event and a client context whose bedrockAgentCoreMessageVersion is "1.0" and whose gateway id,
    target id and tool name are those of the call.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-add-target-lambda.html
    """
    iam = ctx.client("iam")
    awslambda = ctx.client("lambda")
    control = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")

    function_arn = _create_function(ctx, iam, awslambda, _TOOL_SOURCE)
    role_arn = _gateway_role(ctx, iam, [function_arn])
    gateway_id, gateway_url = _create_gateway(ctx, control, role_arn)
    target_name = ("ctxtool" + ctx.unique_name("").replace("-", ""))[:40]
    target_id = _create_target(ctx, control, gateway_id, target_name, function_arn)

    mcp = _Mcp(ctx, gateway_url, agentcore)
    qualified = f"{target_name}___{_TOOL}"
    listed = mcp.call("tools/list", {})
    names = [t["name"] for t in listed["result"]["tools"]]
    assert qualified in names, f"tools/list advertises {names!r}, expected {qualified!r} among them"

    arguments = {"city": "Springfield", "units": "metric"}
    answer = mcp.call("tools/call", {"name": qualified, "arguments": arguments})
    result = answer["result"]
    assert result.get("isError") is not True, f"tools/call reported a tool error: {result!r}"
    seen = json.loads(result["content"][0]["text"])

    assert seen["event"] == arguments, (
        f"the target's event was {seen['event']!r}, expected exactly the tool arguments "
        f"{arguments!r}"
    )
    custom = seen["custom"]
    expected = {
        "bedrockAgentCoreMessageVersion": "1.0",
        "bedrockAgentCoreGatewayId": gateway_id,
        "bedrockAgentCoreTargetId": target_id,
        "bedrockAgentCoreToolName": qualified,
    }
    for key, want in expected.items():
        assert custom.get(key) == want, (
            f"client context {key}={custom.get(key)!r}, expected {want!r}; keys {sorted(custom)!r}"
        )
    for key in ("bedrockAgentCoreAwsRequestId", "bedrockAgentCoreMcpMessageId"):
        assert isinstance(custom.get(key), str) and custom[key], (
            f"client context {key} is {custom.get(key)!r}, expected a non-empty string"
        )


class _Mcp:
    """JSON-RPC to the gateway's MCP endpoint, SigV4-signed as the check's own principal."""

    def __init__(self, ctx, gateway_url, signer_client):
        url = ctx.endpoint_url(gateway_url).rstrip("/")
        # The MCP surface is the published URL's /mcp path; a URL already naming it is kept.
        self.url = url if urlsplit(url).path.endswith("/mcp") else url + "/mcp"
        self.region = ctx.region
        self.verify = ctx.http_verify
        self.creds = signer_client._request_signer._credentials.get_frozen_credentials()
        self.next_id = 1

    def call(self, method, params):
        body = json.dumps(
            {"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params}
        )
        self.next_id += 1
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": _MCP_VERSION,
        }
        req = AWSRequest(method="POST", url=self.url, data=body.encode(), headers=headers)
        SigV4Auth(self.creds, "bedrock-agentcore", self.region).add_auth(req)
        resp = requests.post(
            self.url, data=body.encode(), headers=dict(req.headers.items()),
            verify=self.verify, timeout=60,
        )
        assert resp.status_code == 200, f"{method} answered HTTP {resp.status_code}: {resp.text[:300]!r}"
        text = resp.text.strip()
        if not text.startswith("{"):
            frames = [ln[5:].strip() for ln in text.splitlines() if ln.startswith("data:")]
            assert frames, f"{method} answered neither JSON nor SSE data: {text[:300]!r}"
            text = frames[-1]
        message = json.loads(text)
        assert "error" not in message, f"{method} answered a JSON-RPC error: {message['error']!r}"
        return message


def _create_function(ctx, iam, awslambda, source) -> str:
    """A function whose role trusts Lambda and grants nothing else."""
    role_name = ctx.unique_name("sim2real-xsvc-fn-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
             "Action": "sts:AssumeRole"}
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("tool.py", source)
    name = ctx.unique_name("sim2real-xsvc-tool-")[:64]

    def attempt():
        try:
            return awslambda.create_function(
                FunctionName=name, Runtime=_RUNTIME, Role=role_arn, Handler="tool.handler",
                Code={"ZipFile": archive.getvalue()}, Timeout=20, Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            # A just-created role may not be assumable yet; only that refusal is retried.
            if exc.response["Error"]["Code"] == "InvalidParameterValueException" and (
                "cannot be assumed" in exc.response["Error"]["Message"]
            ):
                return None
            raise

    arn = _poll(attempt, lambda r: r is not None, ctx, what="CreateFunction accepted the new role")
    ctx.on_cleanup(
        _teardown(lambda: awslambda.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    state = _poll(
        lambda: awslambda.get_function_configuration(FunctionName=name)["State"],
        lambda s: s in ("Active", "Failed"), ctx, what=f"function {name} active",
    )
    assert state == "Active", f"function settled at {state!r}, expected 'Active'"
    return arn


def _gateway_role(ctx, iam, function_arns) -> str:
    """The gateway's service role, allowed to invoke exactly the given functions."""
    role_name = ctx.unique_name("sim2real-xsvc-gw-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
             "Action": "sts:AssumeRole",
             "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": function_arns}
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="invoke", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="invoke"), "NoSuchEntity"
    ))
    return role_arn


def _create_gateway(ctx, control, role_arn):
    name = ("ctxgw" + ctx.unique_name("").replace("-", ""))[:48]
    created = control.create_gateway(
        name=name, roleArn=role_arn, protocolType="MCP", authorizerType="AWS_IAM",
        tags={"sim2real": CHECK},
    )
    gateway_id = created["gatewayId"]
    ctx.on_cleanup(lambda gid=gateway_id: _delete_gateway(ctx, control, gid))
    assert _GATEWAY_ID.fullmatch(gateway_id), (
        f"CreateGateway returned gatewayId {gateway_id!r}, expected the name-dash-10-character form"
    )
    published = urlsplit(created["gatewayUrl"])
    assert published.scheme == "https" and gateway_id in (published.hostname or ""), (
        f"CreateGateway returned gatewayUrl {created['gatewayUrl']!r}, expected an https URL "
        f"whose host names gateway {gateway_id!r}"
    )
    status = _poll(
        lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
        lambda s: s in ("READY", "FAILED"), ctx, what=f"gateway {gateway_id} ready",
    )
    assert status == "READY", f"gateway settled at {status!r}, expected 'READY'"
    return gateway_id, created["gatewayUrl"]


def _create_target(ctx, control, gateway_id, name, function_arn) -> str:
    schema = [{
        "name": _TOOL,
        "description": "Report the call it received.",
        "inputSchema": {
            "type": "object",
            "properties": {"city": {"type": "string"}, "units": {"type": "string"}},
            "required": ["city"],
        },
    }]

    def attempt():
        try:
            return control.create_gateway_target(
                gatewayIdentifier=gateway_id, name=name,
                targetConfiguration={"mcp": {"lambda": {
                    "lambdaArn": function_arn, "toolSchema": {"inlinePayload": schema}}}},
                credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
            )["targetId"]
        except ClientError as exc:
            # The gateway's fresh role, or its grant, may not have propagated yet.
            message = exc.response["Error"]["Message"]
            if exc.response["Error"]["Code"] == "ValidationException" and (
                "AssumeRole" in message or "lacks permission to invoke" in message
            ):
                return None
            raise

    target_id = _poll(attempt, lambda r: r is not None, ctx, what="CreateGatewayTarget accepted")
    assert _TARGET_ID.fullmatch(target_id), (
        f"CreateGatewayTarget returned targetId {target_id!r}, expected 10 letters or digits"
    )
    status = _poll(
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id)["status"],
        lambda s: s in ("READY", "FAILED", "SYNCHRONIZE_UNSUCCESSFUL"), ctx,
        what=f"target {target_id} ready",
    )
    assert status == "READY", f"target settled at {status!r}, expected 'READY'"
    return target_id


def _delete_gateway(ctx, control, gateway_id):
    """Delete each target, then the gateway, waiting for each to be gone."""
    pages = control.get_paginator("list_gateway_targets").paginate(gatewayIdentifier=gateway_id)
    for target_id in [t["targetId"] for page in pages for t in page.get("items", [])]:
        _delete_and_wait(
            ctx,
            lambda tid=target_id: control.delete_gateway_target(
                gatewayIdentifier=gateway_id, targetId=tid),
            lambda tid=target_id: control.get_gateway_target(
                gatewayIdentifier=gateway_id, targetId=tid),
            f"target {target_id}",
        )
    _delete_and_wait(
        ctx,
        lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
        lambda: control.get_gateway(gatewayIdentifier=gateway_id),
        f"gateway {gateway_id}",
    )


def _delete_and_wait(ctx, delete, read, what, attempts=10):
    """Delete once the resource accepts it, then read until not found; raise when time runs out."""
    budget = max(20.0, (ctx.time_left() or 120.0) - 5.0)
    deadline = time.monotonic() + budget
    deleted = False
    pause = 2.0
    for _ in range(attempts * 6):
        if not deleted:
            try:
                delete()
                deleted = True
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code not in ("ConflictException", "ValidationException") or attempts <= 0:
                    raise
                attempts -= 1
        else:
            try:
                read()
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
        if time.monotonic() >= deadline:
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)
    raise AssertionError(f"teardown: {what} still present after {budget:.0f} s")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(probe, done, ctx, *, what, floor_s=5.0, cap_s=240.0, interval_s=2.0):
    """Read until ``done`` holds, within the check's remaining time; raise on timeout."""
    budget = max(floor_s, min(cap_s, (ctx.time_left() or cap_s) - 60.0))
    deadline = time.monotonic() + budget
    last = probe()
    while not done(last):
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not reached within {budget:.0f} s; last {last!r}")
        time.sleep(interval_s)
        last = probe()
    return last


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
