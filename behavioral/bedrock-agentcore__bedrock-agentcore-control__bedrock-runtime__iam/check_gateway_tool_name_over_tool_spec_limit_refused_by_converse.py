"""gateway-tool-name-over-tool-spec-limit-refused-by-converse."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import EnvProvider, SharedCredentialProvider
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-tool-name-over-tool-spec-limit-refused-by-converse"
GROUP = "tool-schema"
SERVICES = ["bedrock-agentcore", "bedrock-agentcore-control", "bedrock-runtime", "iam"]

_MODEL = "us.amazon.nova-micro-v1:0"
_PROTOCOL = "2025-03-26"
_OPERATION = "logVisit"
_PROP = "visitor_note"
_SHORT_TARGET = "visits"
_LONG_TARGET = "visit-ledger-" + "r" * 47
_SETTLING = ("CREATING", "UPDATING", "DELETING", "SYNCHRONIZING")


def _keep_unless_missing(undo, *codes: str):
    """A cleanup running ``undo``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _settle(read, ready, *, budget_s: float, label: str):
    """Re-read until ``ready(value)``; raise naming the last value when ``budget_s`` runs out."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{label} did not settle in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _remove(read, delete, *, budget_s: float, label: str) -> None:
    """Let a settling status finish, delete once, then read until ResourceNotFoundException."""
    try:
        _settle(lambda: read()["status"], lambda s: s not in _SETTLING,
                budget_s=budget_s, label=label)
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    stop = time.monotonic() + budget_s
    while True:
        try:
            state = read()["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"{label} still reads {state!r} after its delete")
        time.sleep(2)


def _visit_api() -> str:
    """An OpenAPI document whose one POST operation takes a JSON body with a string field."""
    return json.dumps({
        "openapi": "3.0.0",
        "info": {"title": "visit-log", "version": "1.0.0"},
        "servers": [{"url": "https://example.com"}],
        "paths": {"/visits": {"post": {
            "operationId": _OPERATION,
            "description": "Records a visit.",
            "requestBody": {"required": True, "content": {"application/json": {"schema": {
                "type": "object",
                "properties": {_PROP: {"type": "string", "description": "Free text."}},
            }}}},
            "responses": {"200": {"description": "Recorded."}},
        }}},
    })


def _keys(ctx):
    """The run's own frozen credentials, read from the environment handed to launched tools."""
    env = ctx.subprocess_env()
    found = EnvProvider(environ=env).load()
    if found is None and env.get("AWS_SHARED_CREDENTIALS_FILE"):
        found = SharedCredentialProvider(
            creds_filename=env["AWS_SHARED_CREDENTIALS_FILE"],
            profile_name=env.get("AWS_PROFILE", "default"),
        ).load()
    assert found is not None, "the tool environment carries no signing credentials"
    return found.get_frozen_credentials()


def _tools_list(ctx, url: str, keys) -> list[dict]:
    """The tools a SigV4-signed MCP tools/list on ``url`` advertises."""
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    headers = {"content-type": "application/json",
               "accept": "application/json, text/event-stream",
               "MCP-Protocol-Version": _PROTOCOL}
    request = AWSRequest(method="POST", url=url, data=body, headers=headers)
    SigV4Auth(keys, "bedrock-agentcore", ctx.region).add_auth(request)
    dial, extra = ctx.endpoint_route(url)
    reply = requests.post(dial, data=body, headers={**dict(request.headers.items()), **extra},
                          verify=ctx.http_verify, timeout=60)
    assert reply.status_code == 200, (
        f"tools/list answered HTTP {reply.status_code}, expected 200: {reply.text[:200]!r}"
    )
    text = reply.text.strip()
    if not text.startswith("{"):
        frames = [line[5:].strip() for line in text.splitlines() if line.startswith("data:")]
        assert frames, f"tools/list reply is neither JSON nor SSE: {text[:200]!r}"
        text = frames[-1]
    return json.loads(text)["result"]["tools"]


def _converse(runtime, tool: dict):
    """One short Converse turn offering ``tool`` exactly as the gateway advertised it."""
    spec = {"name": tool["name"], "description": tool.get("description") or "A tool.",
            "inputSchema": {"json": tool["inputSchema"]}}
    return runtime.converse(
        modelId=_MODEL,
        messages=[{"role": "user", "content": [{"text": "Say hello in one word."}]}],
        toolConfig={"tools": [{"toolSpec": spec}]},
        inferenceConfig={"maxTokens": 16, "temperature": 0},
    )


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:e2e",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A gateway names each OpenAPI tool <target>___<operationId> even past the 64 characters a
    Converse tool name allows, and Converse refuses that advertised tool spec while it accepts
    the same operation advertised under a short target name.
    """
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")
    runtime = ctx.client("bedrock-runtime")

    role_name = ctx.unique_name("sim2real-tspec-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_keep_unless_missing(lambda: iam.delete_role(RoleName=role_name),
                                        "NoSuchEntity"))

    gateway = None
    for attempt in range(6):
        try:
            gateway = control.create_gateway(
                name=("sim2realtspec" + ctx.unique_name("").replace("-", ""))[:48],
                roleArn=role_arn, authorizerType="AWS_IAM", protocolType="MCP",
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A just-created role can be refused until IAM propagates it; nothing exposes when.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)
    gateway_id = gateway["gatewayId"]
    ctx.on_cleanup(lambda: _remove(
        lambda: control.get_gateway(gatewayIdentifier=gateway_id),
        lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
        budget_s=25, label="gateway"))
    assert not (p := ctx.published_url_mismatch(gateway["gatewayUrl"])), p
    status = _settle(lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
                     lambda s: s not in _SETTLING, budget_s=240, label="gateway")
    assert status == "READY", f"gateway settled at {status!r}, expected 'READY'"

    for target_name in (_SHORT_TARGET, _LONG_TARGET):
        target_id = control.create_gateway_target(
            gatewayIdentifier=gateway_id, name=target_name,
            targetConfiguration={"mcp": {"openApiSchema": {"inlinePayload": _visit_api()}}},
            credentialProviderConfigurations=[{
                "credentialProviderType": "GATEWAY_IAM_ROLE",
                "credentialProvider": {"iamCredentialProvider": {"service": "execute-api"}},
            }],
        )["targetId"]
        ctx.on_cleanup(lambda tid=target_id: _remove(
            lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=tid),
            lambda: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=tid),
            budget_s=25, label="gateway target"))
        settled = _settle(
            lambda tid=target_id: control.get_gateway_target(
                gatewayIdentifier=gateway_id, targetId=tid),
            lambda t: t["status"] not in _SETTLING, budget_s=240, label=target_name)
        assert settled["status"] == "READY", (
            f"target {target_name!r} settled at {settled['status']!r}, expected 'READY': "
            f"{settled.get('statusReasons')!r}"
        )

    advertised = {t["name"]: t for t in _tools_list(ctx, gateway["gatewayUrl"], _keys(ctx))}
    short_tool = f"{_SHORT_TARGET}___{_OPERATION}"
    long_tool = f"{_LONG_TARGET}___{_OPERATION}"
    assert sorted(advertised) == sorted([short_tool, long_tool]), (
        f"tools/list advertised {sorted(advertised)!r}, expected {sorted([short_tool, long_tool])!r}"
    )
    for tool_name in (short_tool, long_tool):
        listed = sorted(advertised[tool_name]["inputSchema"].get("properties", {}))
        assert listed == [_PROP], (
            f"{tool_name!r} advertises properties {listed!r}, expected exactly [{_PROP!r}]"
        )

    plain = _converse(runtime, advertised[short_tool])
    assert plain["output"]["message"]["role"] == "assistant", (
        f"Converse with the compliant tool returned {plain.get('output')!r}"
    )

    try:
        odd = _converse(runtime, advertised[long_tool])
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(
            f"Converse accepted a tool name of {len(long_tool)} characters: {odd.get('output')!r}"
        )
    want = ("ValidationException",
            f"1 validation error detected: Value '{long_tool}' at "
            "'toolConfig.tools.1.member.toolSpec.name' failed to satisfy constraint: "
            "Member must have length less than or equal to 64")
    assert got == want, f"Converse answered {got!r} for the long tool name, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
