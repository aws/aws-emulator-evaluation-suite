"""gateway-rest-stage-tool-arguments-reach-stage-request."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-rest-stage-tool-arguments-reach-stage-request"
GROUP = "mcp-rest-stage-target"
SERVICES = ["apigateway", "bedrock-agentcore", "bedrock-agentcore-control"]

STAGE_ID = "api"
TARGET_ID_NAME = "parcels"
OPERATION = "trackParcel"
MCP_VERSION_HEADER = "2025-03-26"
# The MOCK answer is rendered from the method request the gateway sent, so the body can only
# carry these values if the tool arguments became the path parameter and the query string.
ECHO = '{"parcel": "$input.params(\'parcelId\')", "unit": "$input.params(\'unit\')"}'


def _ok_if(code, step):
    """A cleanup step where ``code`` means the resource is already gone; other errors raise."""

    def run_step():
        try:
            step()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return run_step


def _await(read, ok, *, budget, name):
    """Poll ``read`` every 2 s until ``ok(value)``; raise with ``name`` and the last value."""
    end = time.monotonic() + budget
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{name} did not settle in {budget}s: {value!r}")
        time.sleep(2)


def _drop(delete, get):
    """Delete an AgentCore resource and wait for its get to answer ResourceNotFoundException."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    end = time.monotonic() + 50
    while time.monotonic() < end:
        try:
            get()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("AgentCore resource still answers 50s after its delete")


def _parcel_api(ctx, apigw):
    """GET /parcels/{parcelId}?unit=, IAM-authorized, whose MOCK body echoes both parameters."""
    api = apigw.create_rest_api(name=ctx.unique_name("sim2real-xsvc-parcel"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})
    api_id = api["id"]
    ctx.on_cleanup(_ok_if("NotFoundException", lambda: apigw.delete_rest_api(restApiId=api_id)))
    parent = apigw.create_resource(restApiId=api_id, parentId=api["rootResourceId"],
                                   pathPart="parcels")["id"]
    leaf = apigw.create_resource(restApiId=api_id, parentId=parent,
                                 pathPart="{parcelId}")["id"]
    apigw.put_method(restApiId=api_id, resourceId=leaf, httpMethod="GET",
                     authorizationType="AWS_IAM", operationName=OPERATION,
                     requestParameters={"method.request.path.parcelId": True,
                                        "method.request.querystring.unit": True})
    apigw.put_integration(restApiId=api_id, resourceId=leaf, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=leaf, httpMethod="GET",
                              statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=leaf, httpMethod="GET",
                                   statusCode="200",
                                   responseTemplates={"application/json": ECHO})
    apigw.create_deployment(restApiId=api_id, stageName=STAGE_ID)
    return api_id


def _service_role(ctx, iam, api_id):
    """Role bedrock-agentcore.amazonaws.com assumes, allowed to invoke this API's stage."""
    role = ctx.unique_name("sim2real-xsvc-pcrole")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_ok_if("NoSuchEntity", lambda: iam.delete_role(RoleName=role)))
    resource = f"arn:{arn.split(':')[1]}:execute-api:{ctx.region}:{ctx.account}:{api_id}/{STAGE_ID}/*/*"
    iam.put_role_policy(RoleName=role, PolicyName="parcel-invoke", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "execute-api:Invoke", "Resource": resource}]}))
    ctx.on_cleanup(_ok_if("NoSuchEntity", lambda: iam.delete_role_policy(
        RoleName=role, PolicyName="parcel-invoke")))
    return arn


def _mcp_message(ctx, url, method, params):
    """One SigV4-signed MCP JSON-RPC exchange; the reply as JSON, from a body or an SSE frame."""
    env = ctx.subprocess_env()
    signer_keys = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                              env.get("AWS_SESSION_TOKEN"))
    data = json.dumps({"jsonrpc": "2.0", "id": 11, "method": method, "params": params})
    signed = AWSRequest(method="POST", url=url, data=data, headers={
        "content-type": "application/json", "accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": MCP_VERSION_HEADER})
    SigV4Auth(signer_keys, "bedrock-agentcore", ctx.region).add_auth(signed)
    dial, added = ctx.endpoint_route(url)
    reply = requests.post(dial, data=data, headers={**dict(signed.headers), **added},
                          verify=ctx.http_verify, timeout=60)
    assert reply.status_code == 200, f"{method}: HTTP {reply.status_code}: {reply.text[:300]!r}"
    content = reply.text.strip()
    if content.startswith("{"):
        return json.loads(content)
    frames = [ln[5:].strip() for ln in content.splitlines() if ln.startswith("data:")]
    assert frames, f"{method}: neither JSON nor SSE in the reply: {content[:300]!r}"
    return json.loads(frames[-1])


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:e2e",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """tools/call arguments for a REST stage tool become the HTTP request's path parameter and
    query string: the stage's answer carries exactly the values the agent passed.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-api-gateway.html
    """
    apigw = ctx.client("apigateway")
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")

    api_id = _parcel_api(ctx, apigw)
    role_arn = _service_role(ctx, iam, api_id)

    gateway = control.create_gateway(
        name=ctx.unique_name("sim2real-xsvc-args"), roleArn=role_arn,
        authorizerType="AWS_IAM", tags={"sim2real": CHECK})
    gateway_id = gateway["gatewayId"]
    ctx.on_cleanup(lambda: _drop(lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
                                 lambda: control.get_gateway(gatewayIdentifier=gateway_id)))
    assert not (why := ctx.published_url_mismatch(gateway["gatewayUrl"])), why
    gw_status = _await(lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
                       lambda s: s != "CREATING", budget=240, name="gateway")
    assert gw_status == "READY", f"gateway reached {gw_status!r}, expected 'READY'"

    target_id = control.create_gateway_target(
        gatewayIdentifier=gateway_id, name=TARGET_ID_NAME,
        targetConfiguration={"mcp": {"apiGateway": {
            "restApiId": api_id, "stage": STAGE_ID,
            "apiGatewayToolConfiguration": {
                "toolFilters": [{"filterPath": "/parcels/{parcelId}", "methods": ["GET"]}]},
        }}},
        credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
    )["targetId"]
    ctx.on_cleanup(lambda: _drop(
        lambda: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id)))
    settled = _await(
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        lambda t: t["status"] not in ("CREATING", "UPDATING", "SYNCHRONIZING"),
        budget=240, name="gateway target")
    assert settled["status"] == "READY", (
        f"target reached {settled['status']!r}: {settled.get('statusReasons')!r}")

    url = gateway["gatewayUrl"].rstrip("/") + "/mcp"
    tool = f"{TARGET_ID_NAME}___{OPERATION}"
    tools = _mcp_message(ctx, url, "tools/list", {})["result"]["tools"]
    assert [t["name"] for t in tools] == [tool], f"tools/list advertised {tools!r}"
    schema = tools[0]["inputSchema"]
    assert sorted(schema.get("required", [])) == ["parcelId", "unit"], (
        f"the tool's input schema requires {schema.get('required')!r}, "
        "expected the path parameter and the required query string")

    parcel, unit = ctx.unique_name("p"), ctx.unique_name("u")
    answer = None
    for attempt in range(8):
        answer = _mcp_message(ctx, url, "tools/call", {
            "name": tool, "arguments": {"parcelId": parcel, "unit": unit}})
        if "result" in answer and not answer["result"].get("isError"):
            break
        time.sleep(min(2 ** attempt, 15))
    else:
        raise AssertionError(f"tools/call {tool!r} was never served: {answer!r}")
    echoed = json.loads(answer["result"]["content"][0]["text"])
    assert echoed == {"parcel": parcel, "unit": unit}, (
        f"the stage saw {echoed!r}, expected the parcelId and unit arguments passed")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
