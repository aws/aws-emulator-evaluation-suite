"""gateway-rest-stage-tool-override-replaces-operation-name."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-rest-stage-tool-override-replaces-operation-name"
GROUP = "mcp-rest-stage-target"
SERVICES = ["apigateway", "bedrock-agentcore", "bedrock-agentcore-control"]

STAGE = "prod"
TARGET = "ledger"
MCP_REVISION = "2025-03-26"
RENAMED = "readLedgerEntries"
RENAMED_ABOUT = "Returns the entries recorded in the ledger."


def _tolerate(code, action):
    """Cleanup that runs ``action``, accepting ``code`` as already gone and raising otherwise."""

    def cleanup():
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return cleanup


def _settle(read, finished, *, limit_s, subject):
    """Read until ``finished(value)``; fail naming ``subject`` and the last value at the limit."""
    give_up = time.monotonic() + limit_s
    while True:
        value = read()
        if finished(value):
            return value
        if time.monotonic() > give_up:
            raise AssertionError(f"{subject} still unsettled after {limit_s}s: {value!r}")
        time.sleep(2)


def _remove_and_confirm(remove, describe):
    """Remove an AgentCore resource and read it until ResourceNotFoundException answers."""
    try:
        remove()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    give_up = time.monotonic() + 50
    while time.monotonic() < give_up:
        try:
            describe()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("AgentCore resource still readable 50s after its delete")


def _ledger_api(ctx, apigw, marker):
    """IAM-authorized GET and POST /ledger with operation names, each answering a MOCK body."""
    api = apigw.create_rest_api(name=ctx.unique_name("sim2real-xsvc-ledger"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})
    api_id = api["id"]
    ctx.on_cleanup(_tolerate("NotFoundException",
                             lambda: apigw.delete_rest_api(restApiId=api_id)))
    ledger = apigw.create_resource(restApiId=api_id, parentId=api["rootResourceId"],
                                   pathPart="ledger")["id"]
    for verb, operation in (("GET", "fetchLedger"), ("POST", "appendLedger")):
        apigw.put_method(restApiId=api_id, resourceId=ledger, httpMethod=verb,
                         authorizationType="AWS_IAM", operationName=operation)
        apigw.put_integration(restApiId=api_id, resourceId=ledger, httpMethod=verb, type="MOCK",
                              requestTemplates={"application/json": '{"statusCode": 200}'})
        apigw.put_method_response(restApiId=api_id, resourceId=ledger, httpMethod=verb,
                                  statusCode="200")
        apigw.put_integration_response(
            restApiId=api_id, resourceId=ledger, httpMethod=verb, statusCode="200",
            responseTemplates={"application/json": json.dumps({"verb": verb, "marker": marker})})
    apigw.create_deployment(restApiId=api_id, stageName=STAGE)
    return api_id


def _gateway_role(ctx, iam, api_id):
    """Role trusted by bedrock-agentcore.amazonaws.com that may invoke this stage alone."""
    name = ctx.unique_name("sim2real-xsvc-ldrole")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_tolerate("NoSuchEntity", lambda: iam.delete_role(RoleName=name)))
    stage_arn = f"arn:{arn.split(':')[1]}:execute-api:{ctx.region}:{ctx.account}:{api_id}/{STAGE}/*/*"
    iam.put_role_policy(RoleName=name, PolicyName="ledger-invoke", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "execute-api:Invoke", "Resource": stage_arn}]}))
    ctx.on_cleanup(_tolerate("NoSuchEntity", lambda: iam.delete_role_policy(
        RoleName=name, PolicyName="ledger-invoke")))
    return arn


def _jsonrpc(ctx, endpoint, method, params):
    """Send one SigV4-signed MCP JSON-RPC request; return the decoded message (JSON or SSE)."""
    env = ctx.subprocess_env()
    keys = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                       env.get("AWS_SESSION_TOKEN"))
    body = json.dumps({"jsonrpc": "2.0", "id": 3, "method": method, "params": params})
    req = AWSRequest(method="POST", url=endpoint, data=body, headers={
        "content-type": "application/json", "accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": MCP_REVISION})
    SigV4Auth(keys, "bedrock-agentcore", ctx.region).add_auth(req)
    target_url, more = ctx.endpoint_route(endpoint)
    resp = requests.post(target_url, data=body, headers={**dict(req.headers), **more},
                         verify=ctx.http_verify, timeout=60)
    assert resp.status_code == 200, f"{method} got HTTP {resp.status_code}: {resp.text[:300]!r}"
    raw = resp.text.strip()
    if raw.startswith("{"):
        return json.loads(raw)
    frames = [ln[5:].strip() for ln in raw.splitlines() if ln.startswith("data:")]
    assert frames, f"{method} answered neither JSON nor SSE: {raw[:300]!r}"
    return json.loads(frames[-1])


def _call_ok(ctx, endpoint, tool):
    """tools/call ``tool`` until it is served, bounded, while the role's grant propagates."""
    last = None
    for attempt in range(8):
        last = _jsonrpc(ctx, endpoint, "tools/call", {"name": tool, "arguments": {}})
        if "result" in last and not last["result"].get("isError"):
            return json.loads(last["result"]["content"][0]["text"])
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"tools/call {tool!r} was never served: {last!r}")


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:e2e",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A tool override's name and description replace the method's operation name as the tool,
    the operation name stops being callable, and a method without an override keeps its own name.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-api-gateway.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/mcp-server.html
    """
    apigw = ctx.client("apigateway")
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")

    marker = ctx.unique_name("m")
    api_id = _ledger_api(ctx, apigw, marker)
    role_arn = _gateway_role(ctx, iam, api_id)

    gateway = control.create_gateway(
        name=ctx.unique_name("sim2real-xsvc-ovr"), roleArn=role_arn,
        authorizerType="AWS_IAM", tags={"sim2real": CHECK})
    gateway_id = gateway["gatewayId"]
    ctx.on_cleanup(lambda: _remove_and_confirm(
        lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
        lambda: control.get_gateway(gatewayIdentifier=gateway_id)))
    assert not (problem := ctx.published_url_mismatch(gateway["gatewayUrl"])), problem
    state = _settle(lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
                    lambda s: s != "CREATING", limit_s=240, subject="gateway")
    assert state == "READY", f"gateway reached {state!r}, expected 'READY'"

    target_id = control.create_gateway_target(
        gatewayIdentifier=gateway_id, name=TARGET,
        targetConfiguration={"mcp": {"apiGateway": {
            "restApiId": api_id, "stage": STAGE,
            "apiGatewayToolConfiguration": {
                "toolFilters": [{"filterPath": "/ledger", "methods": ["GET", "POST"]}],
                "toolOverrides": [{"path": "/ledger", "method": "GET", "name": RENAMED,
                                   "description": RENAMED_ABOUT}],
            },
        }}},
        credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
    )["targetId"]
    ctx.on_cleanup(lambda: _remove_and_confirm(
        lambda: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id)))
    target = _settle(
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        lambda t: t["status"] not in ("CREATING", "UPDATING", "SYNCHRONIZING"),
        limit_s=240, subject="gateway target")
    assert target["status"] == "READY", (
        f"target reached {target['status']!r}: {target.get('statusReasons')!r}")

    endpoint = gateway["gatewayUrl"].rstrip("/") + "/mcp"
    renamed = f"{TARGET}___{RENAMED}"
    kept = f"{TARGET}___appendLedger"
    tools = {t["name"]: t.get("description") for t in
             _jsonrpc(ctx, endpoint, "tools/list", {})["result"]["tools"]}
    assert sorted(tools) == sorted([renamed, kept]), (
        f"tools/list advertised {sorted(tools)!r}, expected {sorted([renamed, kept])!r}")
    assert tools[renamed] == RENAMED_ABOUT, (
        f"the overridden tool is described as {tools[renamed]!r}, expected {RENAMED_ABOUT!r}")

    assert _call_ok(ctx, endpoint, renamed) == {"verb": "GET", "marker": marker}, (
        "the overridden tool did not answer the GET /ledger body")
    assert _call_ok(ctx, endpoint, kept) == {"verb": "POST", "marker": marker}, (
        "the operation-named tool did not answer the POST /ledger body")

    original = f"{TARGET}___fetchLedger"
    refused = _jsonrpc(ctx, endpoint, "tools/call", {"name": original, "arguments": {}})
    assert "result" not in refused, f"the replaced operation name was served: {refused!r}"
    error = refused.get("error") or {}
    got = (error.get("code"), error.get("message"))
    assert got == (-32602, f"Unknown tool: {original}"), (
        f"tools/call by the replaced operation name answered {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
