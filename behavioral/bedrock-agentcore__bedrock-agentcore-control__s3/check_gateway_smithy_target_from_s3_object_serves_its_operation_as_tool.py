"""gateway-smithy-target-from-s3-object-serves-its-operation-as-tool."""
from __future__ import annotations

import json
import re
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import EnvProvider
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-smithy-target-from-s3-object-serves-its-operation-as-tool"
GROUP = "gateway-target"
SERVICES = ["bedrock-agentcore", "bedrock-agentcore-control", "s3"]

_TARGET = "controlreader"
# Documented id patterns of the GatewayId and TargetId shapes.
_GATEWAY_ID = re.compile(r"([0-9a-z]-?){1,100}-[0-9a-z]{10}")
_TARGET_ID = re.compile(r"[0-9a-zA-Z]{10}")
_MODEL_KEY = "smithy/agentcore-control-get-gateway.json"
_NS = "com.amazonaws.bedrockagentcorecontrol"


def _smithy_model() -> dict:
    """A one-operation restJson1 model of the control plane's GetGateway."""
    rules = {"version": "1.0",
             "parameters": {"Region": {"builtIn": "AWS::Region", "required": True, "type": "String",
                                       "documentation": "The Region to call."}},
             "rules": [{"conditions": [], "type": "endpoint",
                        "endpoint": {"url": "https://bedrock-agentcore-control.{Region}.amazonaws.com",
                                     "properties": {}, "headers": {}}}]}
    text = {"target": "smithy.api#String"}
    return {"smithy": "2.0", "shapes": {
        f"{_NS}#AmazonBedrockAgentCoreControl": {
            "type": "service", "version": "2023-06-05", "operations": [{"target": f"{_NS}#GetGateway"}],
            "traits": {"aws.api#service": {"sdkId": "Bedrock AgentCore Control",
                                           "arnNamespace": "bedrock-agentcore",
                                           "endpointPrefix": "bedrock-agentcore-control"},
                       "aws.auth#sigv4": {"name": "bedrock-agentcore"}, "aws.protocols#restJson1": {},
                       "smithy.rules#endpointRuleSet": rules,
                       "smithy.api#documentation": "Reads AgentCore gateways."}},
        f"{_NS}#GetGateway": {
            "type": "operation", "input": {"target": f"{_NS}#GetGatewayRequest"},
            "output": {"target": f"{_NS}#GetGatewayResponse"},
            "traits": {"smithy.api#http": {"method": "GET", "uri": "/gateways/{gatewayIdentifier}/", "code": 200},
                       "smithy.api#readonly": {},
                       "smithy.api#documentation": "Returns one gateway's id, name and status."}},
        f"{_NS}#GetGatewayRequest": {
            "type": "structure", "traits": {"smithy.api#input": {}},
            "members": {"gatewayIdentifier": {"target": "smithy.api#String", "traits": {
                "smithy.api#httpLabel": {}, "smithy.api#required": {},
                "smithy.api#documentation": "The gateway to read."}}}},
        f"{_NS}#GetGatewayResponse": {
            "type": "structure", "traits": {"smithy.api#output": {}},
            "members": {"gatewayId": text, "name": text, "status": text}},
    }}


def _keys_from_tool_env(ctx):
    found = EnvProvider(environ=ctx.subprocess_env()).load()
    assert found is not None, "the tool environment holds no signing keys"
    return found.get_frozen_credentials()


def _rpc(ctx, url, keys, method, params) -> dict:
    """POST one SigV4-signed JSON-RPC message to the gateway and decode its reply."""
    body = json.dumps({"jsonrpc": "2.0", "id": 41, "method": method, "params": params})
    request = AWSRequest(method="POST", url=url, data=body, headers={
        "content-type": "application/json", "accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-03-26"})
    SigV4Auth(keys, "bedrock-agentcore", ctx.region).add_auth(request)
    dial, extra = ctx.endpoint_route(url)
    reply = requests.post(dial, data=body, headers={**dict(request.headers.items()), **extra},
                          verify=ctx.http_verify, timeout=60)
    assert reply.status_code == 200, f"{method} answered HTTP {reply.status_code}: {reply.text[:300]!r}"
    payload = reply.text.strip()
    if not payload.startswith("{"):
        events = [line[5:].strip() for line in payload.splitlines() if line.startswith("data:")]
        assert events, f"{method} reply carries no JSON: {payload[:300]!r}"
        payload = events[-1]
    return json.loads(payload)


def _gone_after(delete, read, budget_s=150) -> None:
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    end = time.monotonic() + budget_s
    while time.monotonic() < end:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"resource still readable {budget_s}s after its delete")


def _no_entity_ok(fn) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _bucket_teardown(s3, bucket: str) -> None:
    try:
        listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
        if listed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": o["Key"]} for o in listed]})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _settled(read, moving, budget_s, what):
    end = time.monotonic() + budget_s
    while True:
        value = read()
        if value["status"] not in moving:
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} still {value['status']!r} after {budget_s}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "plane:data",
      "dp:endpoint")
def run(ctx) -> None:
    """A Smithy model target read from an S3 object named with its owner account becomes READY,
    lists the model's operation as a tool, and a tools/call runs it against the live API.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-building-smithy-targets.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")

    bucket = ctx.unique_name("sim2real-xsvc-smt-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    loc = {} if ctx.region == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **loc)
    ctx.on_cleanup(lambda: _bucket_teardown(s3, bucket))
    s3.put_object(Bucket=bucket, Key=_MODEL_KEY, Body=json.dumps(_smithy_model()).encode(),
                  ContentType="application/json")

    role = ctx.unique_name("sim2real-xsvc-smt-role-")
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]})
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _no_entity_ok(lambda: iam.delete_role(RoleName=role)))
    iam.put_role_policy(RoleName=role, PolicyName="read-gateways", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "bedrock-agentcore:GetGateway",
             "Resource": f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:gateway/*"},
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/{_MODEL_KEY}"}]}))
    ctx.on_cleanup(lambda: _no_entity_ok(lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-gateways")))

    # fixed-wait: IAM propagation of the new role before CreateGateway validates it.
    time.sleep(8)
    gateway_name = ("sim2realsmt" + ctx.unique_name("").replace("-", ""))[:40]
    gateway = control.create_gateway(name=gateway_name, roleArn=role_arn, protocolType="MCP",
                                     authorizerType="AWS_IAM", tags={"sim2real": CHECK})
    gateway_id = gateway["gatewayId"]
    ctx.on_cleanup(lambda: _gone_after(lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
                                       lambda: control.get_gateway(gatewayIdentifier=gateway_id)))
    assert _GATEWAY_ID.fullmatch(gateway_id), f"CreateGateway returned a gatewayId of length {len(gateway_id)} off its pattern"
    ready = _settled(lambda: control.get_gateway(gatewayIdentifier=gateway_id), {"CREATING"}, 240, "gateway")
    assert ready["status"] == "READY", f"gateway settled at {ready['status']!r}"

    source = {"uri": f"s3://{bucket}/{_MODEL_KEY}", "bucketOwnerAccountId": ctx.account}
    target_id = control.create_gateway_target(
        gatewayIdentifier=gateway_id, name=_TARGET,
        targetConfiguration={"mcp": {"smithyModel": {"s3": source}}},
        credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}])["targetId"]
    ctx.on_cleanup(lambda: _gone_after(
        lambda: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id)))
    assert _TARGET_ID.fullmatch(target_id), f"CreateGatewayTarget returned a targetId of length {len(target_id)} off its pattern"
    target = _settled(lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
                      {"CREATING", "UPDATING", "SYNCHRONIZING"}, 240, "gateway target")
    assert target["status"] == "READY", f"target settled at {target['status']!r}: {target.get('statusReasons')!r}"
    assert target["targetConfiguration"] == {"mcp": {"smithyModel": {"s3": source}}}, (
        "GetGatewayTarget does not echo the S3 model location and its owner account"
    )

    endpoint = ready["gatewayUrl"].rstrip("/")
    mcp_url = endpoint if endpoint.endswith("/mcp") else endpoint + "/mcp"
    keys = _keys_from_tool_env(ctx)
    listing = _rpc(ctx, mcp_url, keys, "tools/list", {})
    tool = f"{_TARGET}___GetGateway"
    names = sorted(t["name"] for t in listing["result"]["tools"])
    assert names == [tool], f"tools/list advertised {names!r}, expected the model's one operation {tool!r}"

    # The gateway's role grant may take a moment to apply on first use; bounded, backing off.
    pause, answer = 2.0, None
    for _ in range(8):
        # The model's endpoint rule parameter is a tool argument beside the operation's input.
        answer = _rpc(ctx, mcp_url, keys, "tools/call",
                      {"name": tool, "arguments": {"gatewayIdentifier": gateway_id, "Region": ctx.region}})
        if "AccessDenied" not in json.dumps(answer.get("result", {})):
            break
        time.sleep(pause)
        pause = min(pause * 1.6, 12.0)
    result = answer.get("result", {})
    assert result.get("isError") is False, f"tools/call reported an error: {json.dumps(answer)[:400]!r}"
    served = json.loads(result["content"][0]["text"])
    assert served.get("gatewayId") == gateway_id, "the tool's GetGateway answer names another gateway"
    assert served.get("name") == gateway_name, f"the tool returned name {served.get('name')!r}"
    assert served.get("status") == "READY", f"the tool returned status {served.get('status')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
