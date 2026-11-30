"""gateway-rest-stage-target-tools-call-returns-stage-response."""
from __future__ import annotations

import json
import re
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import EnvProvider, SharedCredentialProvider
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-rest-stage-target-tools-call-returns-stage-response"
GROUP = "mcp-rest-stage-target"
SERVICES = ["apigateway", "bedrock-agentcore", "bedrock-agentcore-control"]

_STAGE = "live"
_OPERATION = "listInventory"
_MCP_VERSION = "2025-03-26"
_REST_API_ID = re.compile(r"[a-z0-9]{10}")
_GATEWAY_ID = re.compile(r"([0-9a-z]-?){1,100}-[0-9a-z]{10}")
_TARGET_ID = re.compile(r"[0-9a-zA-Z]{10}")


def _signing_credentials(ctx):
    """The run's own keys, read from the environment the context hands the tools it launches."""
    env = ctx.subprocess_env()
    found = EnvProvider(environ=env).load()
    if found is None and env.get("AWS_SHARED_CREDENTIALS_FILE"):
        found = SharedCredentialProvider(
            creds_filename=env["AWS_SHARED_CREDENTIALS_FILE"],
            profile_name=env.get("AWS_PROFILE", "default"),
        ).load()
    assert found is not None, "the run's tool environment carries no signing keys"
    return found.get_frozen_credentials()


def _wait_for(read, settled, *, budget_s, what):
    """Read until ``settled(value)``; raise naming ``what`` and the last value when time runs out."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not settled(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {budget_s}s; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _ignore_missing(undo, code):
    """A teardown that treats only ``code`` as already deleted and raises on anything else."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return run_undo


def _delete_until_gone(delete, read):
    """Delete an AgentCore resource, then read until it answers ResourceNotFoundException."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 150
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("AgentCore resource still readable 150s after its delete")
        time.sleep(2)


def _rest_api_with_mock_get(ctx, apigw, payload):
    """A REST API whose IAM-authorized GET /inventory answers ``payload`` from a MOCK integration."""
    api = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-inv"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )
    api_id = api["id"]
    assert _REST_API_ID.fullmatch(api_id), f"CreateRestApi id has {len(api_id)} chars, not 10"
    ctx.on_cleanup(
        _ignore_missing(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException")
    )
    res = apigw.create_resource(restApiId=api_id, parentId=api["rootResourceId"],
                                pathPart="inventory")["id"]
    apigw.put_method(restApiId=api_id, resourceId=res, httpMethod="GET",
                     authorizationType="AWS_IAM", operationName=_OPERATION)
    apigw.put_integration(restApiId=api_id, resourceId=res, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=res, httpMethod="GET",
                              statusCode="200")
    apigw.put_integration_response(
        restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": json.dumps(payload)},
    )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    return api_id


def _gateway_role(ctx, iam, api_id):
    """A role AgentCore assumes, allowed to invoke every method of the stage and nothing else."""
    name = ctx.unique_name("sim2real-xsvc-invrole")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    partition = arn.split(":")[1]
    stage_arn = f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}/{_STAGE}/*/*"
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "execute-api:Invoke", "Resource": stage_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="stage-invoke",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_ignore_missing(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="stage-invoke"), "NoSuchEntity"))
    return arn


def _mcp(ctx, url, creds, method, params):
    """One SigV4-signed JSON-RPC request to the gateway's MCP endpoint; the parsed reply."""
    body = json.dumps({"jsonrpc": "2.0", "id": 7, "method": method, "params": params})
    headers = {"content-type": "application/json",
               "accept": "application/json, text/event-stream",
               "MCP-Protocol-Version": _MCP_VERSION}
    signed = AWSRequest(method="POST", url=url, data=body, headers=headers)
    SigV4Auth(creds, "bedrock-agentcore", ctx.region).add_auth(signed)
    dial, extra = ctx.endpoint_route(url)
    resp = requests.post(dial, data=body, headers={**dict(signed.headers.items()), **extra},
                         verify=ctx.http_verify, timeout=60)
    assert resp.status_code == 200, (
        f"MCP {method} answered HTTP {resp.status_code}, expected 200: {resp.text[:300]!r}"
    )
    text = resp.text.strip()
    if not text.startswith("{"):
        frames = [ln[5:].strip() for ln in text.splitlines() if ln.startswith("data:")]
        assert frames, f"MCP {method} reply is neither JSON nor SSE data: {text[:300]!r}"
        text = frames[-1]
    return json.loads(text)


def _call_until_served(ctx, url, creds, tool):
    """tools/call ``tool``, retrying a tool error while the new role's permission propagates."""
    reply = None
    for attempt in range(8):
        reply = _mcp(ctx, url, creds, "tools/call", {"name": tool, "arguments": {}})
        if "result" in reply and not reply["result"].get("isError"):
            return reply
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"tools/call {tool!r} never succeeded; last reply {reply!r}")


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:e2e",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A gateway target naming a REST API id and stage turns the stage's method into an MCP tool,
    and tools/call answers with the body that stage's integration returns.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-api-gateway.html
    """
    apigw = ctx.client("apigateway")
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")

    token = ctx.unique_name("inv")
    api_id = _rest_api_with_mock_get(ctx, apigw, {"sku": token, "count": 3})
    role_arn = _gateway_role(ctx, iam, api_id)

    gateway = control.create_gateway(
        name=("sim2realxsvcinv" + ctx.unique_name("").replace("-", ""))[:48],
        roleArn=role_arn,
        authorizerType="AWS_IAM",
        tags={"sim2real": CHECK},
    )
    gateway_id = gateway["gatewayId"]
    assert _GATEWAY_ID.fullmatch(gateway_id), (
        f"CreateGateway gatewayId ({len(gateway_id)} chars) is not a name-derived id "
        "ending in a 10-character suffix"
    )
    ctx.on_cleanup(lambda: _delete_until_gone(
        lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
        lambda: control.get_gateway(gatewayIdentifier=gateway_id)))
    assert not (p := ctx.published_url_mismatch(gateway["gatewayUrl"])), p
    ready = _wait_for(lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
                      lambda s: s != "CREATING", budget_s=240, what="gateway")
    assert ready == "READY", f"gateway settled at {ready!r}, expected 'READY'"

    target_name = "inventory"
    target = control.create_gateway_target(
        gatewayIdentifier=gateway_id,
        name=target_name,
        targetConfiguration={"mcp": {"apiGateway": {
            "restApiId": api_id,
            "stage": _STAGE,
            "apiGatewayToolConfiguration": {
                "toolFilters": [{"filterPath": "/inventory", "methods": ["GET"]}],
            },
        }}},
        credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
    )
    target_id = target["targetId"]
    assert _TARGET_ID.fullmatch(target_id), (
        f"CreateGatewayTarget targetId has {len(target_id)} chars, expected 10 alphanumerics"
    )
    ctx.on_cleanup(lambda: _delete_until_gone(
        lambda: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id)))
    settled = _wait_for(
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        lambda t: t["status"] not in ("CREATING", "UPDATING", "SYNCHRONIZING"),
        budget_s=240, what="gateway target")
    assert settled["status"] == "READY", (
        f"target settled at {settled['status']!r}, expected 'READY': "
        f"{settled.get('statusReasons')!r}"
    )
    stored = settled["targetConfiguration"]["mcp"]["apiGateway"]
    assert (stored["restApiId"], stored["stage"]) == (api_id, _STAGE), (
        f"target stored REST API/stage {(stored['restApiId'], stored['stage'])!r}, "
        f"expected the created API and {_STAGE!r}"
    )

    creds = _signing_credentials(ctx)
    mcp_url = gateway["gatewayUrl"].rstrip("/") + "/mcp"
    tool = f"{target_name}___{_OPERATION}"
    listed = _mcp(ctx, mcp_url, creds, "tools/list", {})
    names = sorted(t["name"] for t in listed["result"]["tools"])
    assert names == [tool], f"tools/list advertised {names!r}, expected exactly {[tool]!r}"

    reply = _call_until_served(ctx, mcp_url, creds, tool)
    content = reply["result"]["content"]
    assert [c["type"] for c in content] == ["text"], f"tools/call content was {content!r}"
    assert json.loads(content[0]["text"]) == {"sku": token, "count": 3}, (
        f"tools/call returned {content[0]['text']!r}, expected the stage's MOCK body "
        f"with sku {token!r} and count 3"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
