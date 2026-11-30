"""gateway-rest-stage-target-method-outside-role-policy-call-rejected."""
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

CHECK = "gateway-rest-stage-target-method-outside-role-policy-call-rejected"
GROUP = "mcp-rest-stage-target"
SERVICES = ["apigateway", "bedrock-agentcore", "bedrock-agentcore-control"]

_STAGE = "edge"
_MCP_VERSION = "2025-03-26"
_TARGET = "records"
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
_DENIAL = re.compile(
    r"User: (?P<principal>\S+) is not authorized to perform: execute-api:Invoke on resource: "
    r"(?P<resource>\S+) because no identity-based policy allows the execute-api:Invoke action"
)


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


def _mock(apigw, api_id, res, verb, operation, body):
    """An IAM-authorized method named ``operation`` whose MOCK integration answers ``body``."""
    apigw.put_method(restApiId=api_id, resourceId=res, httpMethod=verb,
                     authorizationType="AWS_IAM", operationName=operation)
    apigw.put_integration(restApiId=api_id, resourceId=res, httpMethod=verb, type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=res, httpMethod=verb,
                              statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=res, httpMethod=verb,
                                   statusCode="200",
                                   responseTemplates={"application/json": json.dumps(body)})


def _mcp(ctx, url, creds, method, params):
    """One SigV4-signed JSON-RPC request to the gateway's MCP endpoint; the parsed reply."""
    body = json.dumps({"jsonrpc": "2.0", "id": 31, "method": method, "params": params})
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


def _served_text(ctx, url, creds, tool):
    """The text of a successful tools/call, retried while the new role's permission propagates."""
    reply = None
    for attempt in range(10):
        reply = _mcp(ctx, url, creds, "tools/call", {"name": tool, "arguments": {}})
        if "result" in reply and not reply["result"].get("isError"):
            return reply["result"]["content"][0]["text"]
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"tools/call {tool!r} never succeeded; last reply {reply!r}")


def _tool_names(ctx, url, creds):
    reply = _mcp(ctx, url, creds, "tools/list", {})
    return sorted(t["name"] for t in reply["result"]["tools"])


def _settle_target(control, gateway_id, target_id):
    got = _wait_for(
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        lambda t: t["status"] not in ("CREATING", "UPDATING", "SYNCHRONIZING"),
        budget_s=240, what="gateway target")
    assert got["status"] == "READY", (
        f"target settled at {got['status']!r}, expected 'READY': {got.get('statusReasons')!r}"
    )


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A REST stage target calls the stage as the gateway's role: a method the role may not invoke
    answers tools/call with a tool error, and granting the role that method lets the call through.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-api-gateway.html
    """
    apigw = ctx.client("apigateway")
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")
    seed = ctx.unique_name("acl")

    api = apigw.create_rest_api(name=ctx.unique_name("sim2real-xsvc-acl"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})
    api_id = api["id"]
    assert _REST_API_ID.fullmatch(api_id), f"CreateRestApi id has {len(api_id)} chars, not 10"
    ctx.on_cleanup(
        _ignore_missing(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException")
    )
    root = api["rootResourceId"]
    for part, operation in (("open", "readOpen"), ("guarded", "readGuarded")):
        res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart=part)["id"]
        _mock(apigw, api_id, res, "GET", operation, {"path": part, "seed": seed})
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)

    role = ctx.unique_name("sim2real-xsvc-aclrole")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    method_arn = f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}/{_STAGE}/GET"

    def grant(*paths):
        doc = {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "execute-api:Invoke",
            "Resource": [f"{method_arn}/{p}" for p in paths]}]}
        iam.put_role_policy(RoleName=role, PolicyName="scoped-invoke",
                            PolicyDocument=json.dumps(doc))

    grant("open")
    ctx.on_cleanup(_ignore_missing(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="scoped-invoke"),
        "NoSuchEntity"))

    gateway = control.create_gateway(
        name=("sim2realxsvcacl" + ctx.unique_name("").replace("-", ""))[:48],
        roleArn=role_arn, authorizerType="AWS_IAM", exceptionLevel="DEBUG",
        tags={"sim2real": CHECK})
    gateway_id = gateway["gatewayId"]
    assert _GATEWAY_ID.fullmatch(gateway_id), (
        f"CreateGateway gatewayId ({len(gateway_id)} chars) is not a name-derived id "
        "ending in a 10-character suffix"
    )
    ctx.on_cleanup(lambda: _delete_until_gone(
        lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
        lambda: control.get_gateway(gatewayIdentifier=gateway_id)))
    assert not (p := ctx.published_url_mismatch(gateway["gatewayUrl"])), p
    status = _wait_for(lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
                       lambda s: s != "CREATING", budget_s=240, what="gateway")
    assert status == "READY", f"gateway settled at {status!r}, expected 'READY'"

    target_id = control.create_gateway_target(
        gatewayIdentifier=gateway_id, name=_TARGET,
        targetConfiguration={"mcp": {"apiGateway": {
            "restApiId": api_id, "stage": _STAGE,
            "apiGatewayToolConfiguration": {"toolFilters": [
                {"filterPath": "/open", "methods": ["GET"]},
                {"filterPath": "/guarded", "methods": ["GET"]},
            ]},
        }}},
        credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
    )["targetId"]
    assert _TARGET_ID.fullmatch(target_id), (
        f"CreateGatewayTarget targetId has {len(target_id)} chars, expected 10 alphanumerics"
    )
    ctx.on_cleanup(lambda: _delete_until_gone(
        lambda: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id)))
    _settle_target(control, gateway_id, target_id)

    creds = _signing_credentials(ctx)
    url = gateway["gatewayUrl"].rstrip("/") + "/mcp"
    open_tool, guarded_tool = f"{_TARGET}___readOpen", f"{_TARGET}___readGuarded"
    names = _tool_names(ctx, url, creds)
    assert names == sorted([open_tool, guarded_tool]), f"tools/list advertised {names!r}"

    # Positive control: the granted method is served, so the role is assumable and effective.
    opened = json.loads(_served_text(ctx, url, creds, open_tool))
    assert opened == {"path": "open", "seed": seed}, f"the granted tool returned {opened!r}"

    denied = _mcp(ctx, url, creds, "tools/call", {"name": guarded_tool, "arguments": {}})
    assert "result" in denied, f"tools/call for the guarded tool carried no result: {denied!r}"
    result = denied["result"]
    assert result["isError"] is True, f"the guarded tool was served: {result!r}"
    text = result["content"][0]["text"]
    prefix = "Client error: API request failed with status: 403 - "
    assert text.startswith(prefix), f"the tool error does not relay a 403: {text[:120]!r}"
    message = json.loads(text[len(prefix):])["Message"]
    parsed = _DENIAL.fullmatch(message)
    assert parsed, f"the 403 message has an unexpected form: {len(message)} chars"
    principal, resource = parsed.group("principal"), parsed.group("resource")
    expected_principal = (
        f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/gateway-session-invocation"
    )
    assert principal == expected_principal, (
        "the denied caller is not the gateway role's invocation session: "
        f"{principal.rsplit('/', 1)[-1]!r}"
    )
    assert resource.endswith(f":{api_id}/{_STAGE}/GET/guarded"), (
        f"the denied resource is not the guarded method: {resource.split(':')[-1]!r}"
    )

    grant("open", "guarded")
    allowed = json.loads(_served_text(ctx, url, creds, guarded_tool))
    assert allowed == {"path": "guarded", "seed": seed}, (
        f"after the grant the guarded tool returned {allowed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
