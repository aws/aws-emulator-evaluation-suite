"""gateway-rest-stage-wildcard-filter-exposes-each-resource-method."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-rest-stage-wildcard-filter-exposes-each-resource-method"
GROUP = "mcp-rest-stage-target"
SERVICES = ["apigateway", "bedrock-agentcore", "bedrock-agentcore-control"]

STAGE_NAME = "v1"
TARGET_NAME = "crates"
PROTOCOL = "2025-03-26"
# (path part chain, method, operationName); the target filters "/crates/*" for GET and DELETE.
ROUTES = [
    (("crates",), "GET", "listCrates"),
    (("crates",), "POST", "addCrate"),
    (("crates", "{crateId}"), "GET", "readCrate"),
    (("crates", "{crateId}"), "DELETE", "dropCrate"),
    (("crates", "{crateId}"), "PATCH", "relabelCrate"),
    (("crates", "{crateId}", "lid"), "GET", "readLid"),
    (("yard",), "GET", "listYard"),
]


def _gone_on(code, undo):
    """Teardown calling ``undo``; only ``code`` means already deleted, any other error raises."""

    def teardown():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return teardown


def _poll(read, done, *, seconds, label):
    """Repeat ``read`` until ``done`` holds for its value; raise with the last value on timeout."""
    stop = time.monotonic() + seconds
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{label} not settled after {seconds}s: {value!r}")
        time.sleep(2)


def _delete_agentcore(delete, read):
    """Delete, then read until ResourceNotFoundException so dependents outlive the resource."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    stop = time.monotonic() + 50
    while time.monotonic() < stop:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("AgentCore resource still present 50s after delete")


def _build_api(ctx, apigw, token):
    """An IAM-authorized REST API whose every route answers its own route and the token (MOCK)."""
    api = apigw.create_rest_api(name=ctx.unique_name("sim2real-xsvc-crates"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})
    api_id = api["id"]
    ctx.on_cleanup(_gone_on("NotFoundException",
                            lambda: apigw.delete_rest_api(restApiId=api_id)))
    resource_ids = {(): api["rootResourceId"]}
    for chain, method, operation in ROUTES:
        for depth in range(1, len(chain) + 1):
            if chain[:depth] not in resource_ids:
                resource_ids[chain[:depth]] = apigw.create_resource(
                    restApiId=api_id, parentId=resource_ids[chain[:depth - 1]],
                    pathPart=chain[depth - 1])["id"]
        rid = resource_ids[chain]
        params = {"method.request.path.crateId": True} if "{crateId}" in chain else {}
        apigw.put_method(restApiId=api_id, resourceId=rid, httpMethod=method,
                         authorizationType="AWS_IAM", operationName=operation,
                         requestParameters=params)
        apigw.put_integration(restApiId=api_id, resourceId=rid, httpMethod=method, type="MOCK",
                              requestTemplates={"application/json": '{"statusCode": 200}'})
        apigw.put_method_response(restApiId=api_id, resourceId=rid, httpMethod=method,
                                  statusCode="200")
        body = json.dumps({"served": f"{method} /{'/'.join(chain)}", "token": token})
        apigw.put_integration_response(restApiId=api_id, resourceId=rid, httpMethod=method,
                                       statusCode="200",
                                       responseTemplates={"application/json": body})
    apigw.create_deployment(restApiId=api_id, stageName=STAGE_NAME)
    return api_id


def _invoke_role(ctx, iam, api_id):
    """A role the gateway assumes, allowed execute-api:Invoke on the stage only."""
    name = ctx.unique_name("sim2real-xsvc-crrole")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_on("NoSuchEntity", lambda: iam.delete_role(RoleName=name)))
    partition = role_arn.split(":")[1]
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "execute-api:Invoke",
        "Resource": f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}/{STAGE_NAME}/*/*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="invoke-stage", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_gone_on("NoSuchEntity", lambda: iam.delete_role_policy(
        RoleName=name, PolicyName="invoke-stage")))
    return role_arn


def _rpc(ctx, url, method, params):
    """POST one SigV4-signed JSON-RPC message to the MCP endpoint and decode the JSON or SSE reply."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    request = AWSRequest(method="POST", url=url, data=payload, headers={
        "content-type": "application/json", "accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": PROTOCOL})
    SigV4Auth(creds, "bedrock-agentcore", ctx.region).add_auth(request)
    address, extra = ctx.endpoint_route(url)
    answer = requests.post(address, data=payload, headers={**dict(request.headers), **extra},
                           verify=ctx.http_verify, timeout=60)
    assert answer.status_code == 200, f"{method}: HTTP {answer.status_code} {answer.text[:300]!r}"
    text = answer.text.strip()
    if text.startswith("{"):
        return json.loads(text)
    events = [line[5:].strip() for line in text.splitlines() if line.startswith("data:")]
    assert events, f"{method}: reply is neither JSON nor an event stream: {text[:300]!r}"
    return json.loads(events[-1])


def _served(ctx, url, tool, arguments):
    """tools/call until the tool answers without error (the role may still be propagating)."""
    reply = None
    for attempt in range(8):
        reply = _rpc(ctx, url, "tools/call", {"name": tool, "arguments": arguments})
        result = reply.get("result")
        if result is not None and not result.get("isError"):
            return json.loads(result["content"][0]["text"])
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"tools/call {tool!r} kept failing: {reply!r}")


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:e2e",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A wildcard tool filter exposes one tool per resource-and-method pair it matches under the
    path, named by each method's operation name, and each tool calls only its own method.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-api-gateway.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/mcp-server.html
    """
    apigw = ctx.client("apigateway")
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")

    token = ctx.unique_name("tok")
    api_id = _build_api(ctx, apigw, token)
    role_arn = _invoke_role(ctx, iam, api_id)

    gateway = control.create_gateway(
        name=ctx.unique_name("sim2real-xsvc-wild"), roleArn=role_arn,
        authorizerType="AWS_IAM", tags={"sim2real": CHECK})
    gateway_id = gateway["gatewayId"]
    ctx.on_cleanup(lambda: _delete_agentcore(
        lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
        lambda: control.get_gateway(gatewayIdentifier=gateway_id)))
    assert not (bad := ctx.published_url_mismatch(gateway["gatewayUrl"])), bad
    status = _poll(lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
                   lambda s: s != "CREATING", seconds=240, label="gateway")
    assert status == "READY", f"gateway reached {status!r}, expected 'READY'"

    target_id = control.create_gateway_target(
        gatewayIdentifier=gateway_id, name=TARGET_NAME,
        targetConfiguration={"mcp": {"apiGateway": {
            "restApiId": api_id, "stage": STAGE_NAME,
            "apiGatewayToolConfiguration": {
                "toolFilters": [{"filterPath": "/crates/*", "methods": ["GET", "DELETE"]}]},
        }}},
        credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
    )["targetId"]
    ctx.on_cleanup(lambda: _delete_agentcore(
        lambda: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id)))
    target = _poll(
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        lambda t: t["status"] not in ("CREATING", "UPDATING", "SYNCHRONIZING"),
        seconds=240, label="gateway target")
    assert target["status"] == "READY", (
        f"target reached {target['status']!r}: {target.get('statusReasons')!r}")

    url = gateway["gatewayUrl"].rstrip("/") + "/mcp"
    tools = _rpc(ctx, url, "tools/list", {})["result"]["tools"]
    listed = {t["name"]: t.get("inputSchema") for t in tools}
    expected = sorted(f"{TARGET_NAME}___{op}" for op in ("readCrate", "dropCrate", "readLid"))
    assert sorted(listed) == expected, f"tools/list advertised {listed!r}, expected {expected!r}"

    crate = ctx.unique_name("c")
    for operation, route in (("readCrate", "GET /crates/{crateId}"),
                             ("dropCrate", "DELETE /crates/{crateId}"),
                             ("readLid", "GET /crates/{crateId}/lid")):
        got = _served(ctx, url, f"{TARGET_NAME}___{operation}", {"crateId": crate})
        assert got == {"served": route, "token": token}, (
            f"tool for {operation} answered {got!r}, expected the {route} body")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
