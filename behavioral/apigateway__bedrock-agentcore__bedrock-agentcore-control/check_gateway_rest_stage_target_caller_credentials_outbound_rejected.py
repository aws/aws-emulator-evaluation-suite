"""gateway-rest-stage-target-caller-credentials-outbound-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-rest-stage-target-caller-credentials-outbound-rejected"
GROUP = "mcp-rest-stage-target"
SERVICES = ["apigateway", "bedrock-agentcore", "bedrock-agentcore-control"]

STAGE = "main"
TARGET = "quotes"
OPERATION = "fetchQuote"
MCP_PROTOCOL = "2025-03-26"


def _gone_ok(code, act):
    """Cleanup running ``act``; ``code`` reads as already deleted, other errors raise."""

    def cleanup():
        try:
            act()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return cleanup


def _wait(read, done, *, within, label):
    """Read until ``done(value)``, two seconds apart; raise with the last value at ``within``."""
    deadline = time.monotonic() + within
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} unsettled after {within}s: {value!r}")
        time.sleep(2)


def _delete_then_absent(delete, get):
    """Delete an AgentCore resource and get it until it answers ResourceNotFoundException."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 50
    while time.monotonic() < deadline:
        try:
            get()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("AgentCore resource still readable 50s after its delete")


def _quote_api(ctx, apigw, stamp):
    """IAM-authorized GET /quote with an operation name; a MOCK body carries ``stamp``."""
    api = apigw.create_rest_api(name=ctx.unique_name("sim2real-xsvc-quote"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})
    api_id = api["id"]
    ctx.on_cleanup(_gone_ok("NotFoundException", lambda: apigw.delete_rest_api(restApiId=api_id)))
    rid = apigw.create_resource(restApiId=api_id, parentId=api["rootResourceId"],
                                pathPart="quote")["id"]
    apigw.put_method(restApiId=api_id, resourceId=rid, httpMethod="GET",
                     authorizationType="AWS_IAM", operationName=OPERATION)
    apigw.put_integration(restApiId=api_id, resourceId=rid, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="GET",
                              statusCode="200")
    apigw.put_integration_response(
        restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": json.dumps({"stamp": stamp})})
    apigw.create_deployment(restApiId=api_id, stageName=STAGE)
    return api_id


def _role_for(ctx, iam, api_id):
    """Role trusted by the AgentCore service principal, scoped to invoking this stage."""
    rname = ctx.unique_name("sim2real-xsvc-qtrole")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    arn = iam.create_role(RoleName=rname, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok("NoSuchEntity", lambda: iam.delete_role(RoleName=rname)))
    allowed = f"arn:{arn.split(':')[1]}:execute-api:{ctx.region}:{ctx.account}:{api_id}/{STAGE}/*/*"
    iam.put_role_policy(RoleName=rname, PolicyName="quote-invoke", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "execute-api:Invoke", "Resource": allowed}]}))
    ctx.on_cleanup(_gone_ok("NoSuchEntity", lambda: iam.delete_role_policy(
        RoleName=rname, PolicyName="quote-invoke")))
    return arn


def _mcp_post(ctx, url, method, params):
    """A SigV4-signed MCP JSON-RPC POST; returns the JSON body or the last SSE data frame."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    raw = json.dumps({"jsonrpc": "2.0", "id": 9, "method": method, "params": params})
    req = AWSRequest(method="POST", url=url, data=raw, headers={
        "content-type": "application/json", "accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": MCP_PROTOCOL})
    SigV4Auth(creds, "bedrock-agentcore", ctx.region).add_auth(req)
    to, hdrs = ctx.endpoint_route(url)
    res = requests.post(to, data=raw, headers={**dict(req.headers), **hdrs},
                        verify=ctx.http_verify, timeout=60)
    assert res.status_code == 200, f"{method}: HTTP {res.status_code}: {res.text[:300]!r}"
    body = res.text.strip()
    if body.startswith("{"):
        return json.loads(body)
    frames = [ln[5:].strip() for ln in body.splitlines() if ln.startswith("data:")]
    assert frames, f"{method}: no JSON or SSE data in the reply: {body[:300]!r}"
    return json.loads(frames[-1])


def _listed_targets(control, gateway_id):
    """Names of the gateway's targets over every page."""
    found, token = [], None
    while True:
        page = control.list_gateway_targets(gatewayIdentifier=gateway_id,
                                            **({"nextToken": token} if token else {}))
        found += [item["name"] for item in page["items"]]
        token = page.get("nextToken")
        if not token:
            return sorted(found)


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:negative-classes",
    "concern:data-plane",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A REST stage target is refused an outbound credential type outside the ones API Gateway
    targets support and is not created; the same target with the gateway's role is served.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-api-gateway.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/mcp-server.html
    """
    apigw = ctx.client("apigateway")
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")

    stamp = ctx.unique_name("q")
    api_id = _quote_api(ctx, apigw, stamp)
    role_arn = _role_for(ctx, iam, api_id)

    gateway = control.create_gateway(
        name=ctx.unique_name("sim2real-xsvc-cred"), roleArn=role_arn,
        authorizerType="AWS_IAM", tags={"sim2real": CHECK})
    gateway_id = gateway["gatewayId"]
    ctx.on_cleanup(lambda: _delete_then_absent(
        lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
        lambda: control.get_gateway(gatewayIdentifier=gateway_id)))
    assert not (bad_url := ctx.published_url_mismatch(gateway["gatewayUrl"])), bad_url
    up = _wait(lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
               lambda s: s != "CREATING", within=240, label="gateway")
    assert up == "READY", f"gateway reached {up!r}, expected 'READY'"

    config = {"mcp": {"apiGateway": {
        "restApiId": api_id, "stage": STAGE,
        "apiGatewayToolConfiguration": {
            "toolFilters": [{"filterPath": "/quote", "methods": ["GET"]}]}}}}
    try:
        accepted = control.create_gateway_target(
            gatewayIdentifier=gateway_id, name=TARGET, targetConfiguration=config,
            credentialProviderConfigurations=[{"credentialProviderType": "CALLER_IAM_CREDENTIALS"}])
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        made = accepted["targetId"]
        ctx.on_cleanup(lambda: _delete_then_absent(
            lambda: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=made),
            lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=made)))
        raise AssertionError(f"CALLER_IAM_CREDENTIALS was accepted: status {accepted['status']!r}")
    assert got == ("ValidationException", "API Gateway target only supports API_KEY and "
                                          "GATEWAY_IAM_ROLE credential provider types"), (
        f"CALLER_IAM_CREDENTIALS outbound for a REST stage target was answered {got!r}")
    assert _listed_targets(control, gateway_id) == [], "the refused target is listed"

    target_id = control.create_gateway_target(
        gatewayIdentifier=gateway_id, name=TARGET, targetConfiguration=config,
        credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
    )["targetId"]
    ctx.on_cleanup(lambda: _delete_then_absent(
        lambda: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id)))
    target = _wait(
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        lambda t: t["status"] not in ("CREATING", "UPDATING", "SYNCHRONIZING"),
        within=240, label="gateway target")
    assert target["status"] == "READY", (
        f"target reached {target['status']!r}: {target.get('statusReasons')!r}")

    url = gateway["gatewayUrl"].rstrip("/") + "/mcp"
    tool = f"{TARGET}___{OPERATION}"
    names = [t["name"] for t in _mcp_post(ctx, url, "tools/list", {})["result"]["tools"]]
    assert names == [tool], f"tools/list advertised {names!r}, expected {[tool]!r}"
    reply = None
    for attempt in range(8):
        reply = _mcp_post(ctx, url, "tools/call", {"name": tool, "arguments": {}})
        if "result" in reply and not reply["result"].get("isError"):
            break
        time.sleep(min(2 ** attempt, 15))
    else:
        raise AssertionError(f"tools/call {tool!r} was never served: {reply!r}")
    served = json.loads(reply["result"]["content"][0]["text"])
    assert served == {"stamp": stamp}, f"the role-authorized tool answered {served!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
