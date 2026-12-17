"""gateway-passthrough-mcp-and-custom-targets-forward-to-an-iam-stage."""
from __future__ import annotations

import json
import re
import time
from urllib.parse import urlparse

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-passthrough-mcp-and-custom-targets-forward-to-an-iam-stage"
GROUP = "gateway-targets"
SERVICES = ["apigateway", "bedrock-agentcore", "bedrock-agentcore-control"]

_STAGE = "v1"
_TARGETS = {"MCP": "mcpside", "CUSTOM": "plainside"}
_ENUM_REFUSAL = (
    "1 validation error detected: Value 'GRPC' at 'targetConfiguration.http.passthrough.protocolType' "
    "failed to satisfy constraint: Member must satisfy enum value set: [A2A, CUSTOM, INFERENCE, MCP]"
)


def _ignore_missing(undo, *codes: str):
    """A cleanup that runs ``undo`` and treats only the given not-found codes as already gone."""
    def runner() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return runner


def _until(read, done, *, budget_s: float, what: str):
    """Poll ``read`` until ``done(value)``; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {budget_s:.0f}s: last {value!r}")
        time.sleep(2)


def _gone_after_delete(delete, read, missing: str, budget_s: float) -> None:
    """Delete, then read until the resource answers its not-found code."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != missing:
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == missing:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"still readable {budget_s:.0f}s after its delete")
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal; an accepted call fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted where a refusal was expected: {out!r}")


def _signing_keys(ctx) -> Credentials:
    env = ctx.subprocess_env()
    key, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert key and secret, "the run's tool environment holds no signing keys"
    return Credentials(key, secret, env.get("AWS_SESSION_TOKEN"))


def _signed_post(ctx, url: str, creds: Credentials, doc: dict) -> requests.Response:
    """POST ``doc`` to a gateway path, SigV4-signed for bedrock-agentcore."""
    body = json.dumps(doc)
    req = AWSRequest(method="POST", url=url, data=body,
                     headers={"content-type": "application/json"})
    SigV4Auth(creds, "bedrock-agentcore", ctx.region).add_auth(req)
    dial, extra = ctx.endpoint_route(url)
    return requests.post(dial, data=body, headers={**dict(req.headers.items()), **extra},
                         verify=ctx.http_verify, timeout=60)


def _iam_echo_api(ctx, ag, marker: str) -> str:
    """A REST API whose IAM-authorized POST /echo answers the marker and the caller it saw."""
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-ptapi-"),
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK})["id"]

    def drop() -> None:
        for attempt in range(8):
            try:
                ag.delete_rest_api(restApiId=api_id)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "NotFoundException":
                    return
                if code != "TooManyRequestsException" or attempt == 7:
                    raise
                time.sleep(2 ** attempt)
    ctx.on_cleanup(drop)
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), (
        f"CreateRestApi returned an id of length {len(api_id)} that is not ten lowercase alphanumerics"
    )

    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    echo = ag.create_resource(restApiId=api_id, parentId=root, pathPart="echo")["id"]
    ag.put_method(restApiId=api_id, resourceId=echo, httpMethod="POST",
                  authorizationType="AWS_IAM")
    ag.put_integration(restApiId=api_id, resourceId=echo, httpMethod="POST", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=echo, httpMethod="POST", statusCode="200")
    ag.put_integration_response(
        restApiId=api_id, resourceId=echo, httpMethod="POST", statusCode="200",
        responseTemplates={"application/json": (
            '{"marker": "' + marker + '", "path": "$context.resourcePath", '
            '"caller": "$context.identity.userArn"}')})
    for attempt in range(8):
        try:
            ag.create_deployment(restApiId=api_id, stageName=_STAGE)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(2 ** attempt)
    return api_id


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """HTTP passthrough targets of protocolType MCP and CUSTOM both forward a gateway path to an
    IAM-authorized REST stage signed as the gateway's role; a protocolType outside the enum is refused.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-http-passthrough.html
    """
    ag = ctx.client("apigateway")
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")

    marker = ctx.unique_name("pt")
    api_id = _iam_echo_api(ctx, ag, marker)

    role_name = ctx.unique_name("sim2real-xsvc-ptrole-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role_name)}",
                        role["Arn"]), (
        "CreateRole returned an Arn that is not this account's role ARN for the role's name"
    )
    partition = role["Arn"].split(":")[1]
    iam.put_role_policy(RoleName=role_name, PolicyName="invoke-echo", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "execute-api:Invoke",
            "Resource": f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}"
                        f"/{_STAGE}/POST/echo"}]}))
    ctx.on_cleanup(_ignore_missing(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="invoke-echo"),
        "NoSuchEntity"))

    gw_name = ctx.unique_name("sim2real-xsvc-pt").replace("_", "-")[:48].rstrip("-")
    gateway = None
    for attempt in range(10):
        try:
            gateway = control.create_gateway(name=gw_name, roleArn=role["Arn"],
                                             authorizerType="AWS_IAM", tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # a just-created role can be refused until it is assumable by the service
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    gateway_id = gateway["gatewayId"]
    ctx.on_cleanup(lambda: _gone_after_delete(
        lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
        lambda: control.get_gateway(gatewayIdentifier=gateway_id),
        "ResourceNotFoundException", 180))
    assert re.fullmatch(r"([0-9a-z]-?){1,100}-[0-9a-z]{10}", gateway_id), (
        f"CreateGateway returned a gatewayId of length {len(gateway_id)} outside the GatewayId "
        f"pattern"
    )
    status = _until(lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
                    lambda s: s not in ("CREATING", "UPDATING"), budget_s=300, what="gateway")
    assert status == "READY", f"the gateway settled at {status!r}, expected 'READY'"

    endpoint = ctx.api_url(api_id, _STAGE)
    outbound = [{"credentialProviderType": "GATEWAY_IAM_ROLE",
                 "credentialProvider": {"iamCredentialProvider": {
                     "service": "execute-api", "region": ctx.region}}}]
    target_ids = {}
    for proto, name in _TARGETS.items():
        tid = control.create_gateway_target(
            gatewayIdentifier=gateway_id, name=name,
            targetConfiguration={"http": {"passthrough": {
                "endpoint": endpoint, "protocolType": proto}}},
            credentialProviderConfigurations=outbound)["targetId"]
        ctx.on_cleanup(lambda t=tid: _gone_after_delete(
            lambda: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=t),
            lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=t),
            "ResourceNotFoundException", 120))
        assert re.fullmatch(r"[0-9a-zA-Z]{10}", tid), (
            f"CreateGatewayTarget for {proto} returned a targetId of length {len(tid)} that is "
            f"not ten alphanumerics"
        )
        target_ids[proto] = tid
    for proto, tid in target_ids.items():
        got = _until(lambda t=tid: control.get_gateway_target(gatewayIdentifier=gateway_id,
                                                              targetId=t),
                     lambda t: t["status"] not in ("CREATING", "UPDATING", "SYNCHRONIZING"),
                     budget_s=300, what=f"the {proto} target")
        assert got["status"] == "READY", (
            f"the {proto} target settled at {got['status']!r}: {got.get('statusReasons')!r}"
        )
        stored = got["targetConfiguration"]["http"]["passthrough"]["protocolType"]
        assert stored == proto, f"the {proto} target reads back protocolType {stored!r}"

    rejected = _refusal(lambda: control.create_gateway_target(
        gatewayIdentifier=gateway_id, name="grpcside",
        targetConfiguration={"http": {"passthrough": {
            "endpoint": endpoint, "protocolType": "GRPC"}}},
        credentialProviderConfigurations=outbound))
    assert rejected == ("ValidationException", _ENUM_REFUSAL), (
        f"a passthrough target with protocolType 'GRPC' answered {rejected!r}"
    )
    names = {t["name"] for page in control.get_paginator("list_gateway_targets").paginate(
        gatewayIdentifier=gateway_id) for t in page["items"]}
    assert names == set(_TARGETS.values()), (
        f"the gateway lists targets {sorted(names)!r}, expected only {sorted(_TARGETS.values())!r}"
    )

    published = urlparse(gateway["gatewayUrl"])
    creds = _signing_keys(ctx)
    caller_prefix = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role_name}/"
    for proto, name in _TARGETS.items():
        url = f"{published.scheme}://{published.netloc}/{name}/echo"
        call = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        answer = None
        for attempt in range(10):
            answer = _signed_post(ctx, url, creds, call)
            if answer.status_code == 200 or attempt == 9:
                break
            # the role's execute-api grant reaches the stage some time after the target is READY
            time.sleep(min(2 ** attempt, 15))
        assert answer.status_code == 200, (
            f"POST through the {proto} target answered HTTP {answer.status_code}: "
            f"{answer.text[:300]!r}"
        )
        body = answer.json()
        assert (body.get("marker"), body.get("path")) == (marker, "/echo"), (
            f"the {proto} target returned {body!r}, expected the stage's marker and path /echo"
        )
        caller = str(body.get("caller", ""))
        assert caller.startswith(caller_prefix), (
            f"the stage saw a caller of {len(caller.split('/'))} path segments, assumed-role "
            f"{'present' if ':assumed-role/' in caller else 'absent'}, through the {proto} "
            f"target; expected a session of the gateway's own role"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
