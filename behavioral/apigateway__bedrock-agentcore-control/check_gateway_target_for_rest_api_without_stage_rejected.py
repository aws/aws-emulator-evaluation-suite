"""gateway-target-for-rest-api-without-stage-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-target-for-rest-api-without-stage-rejected"
GROUP = "rest-api-target"
SERVICES = ["apigateway", "bedrock-agentcore-control"]

_STAGE = "live"
_TARGET = "catalog"
# Identifier forms from the service models: a REST API id, a gateway id and a target id.
_REST_API_ID = re.compile(r"[a-z0-9]{10}")
_GATEWAY_ID = re.compile(r"([0-9a-z]-?){1,100}-[0-9a-z]{10}")
_TARGET_ID = re.compile(r"[0-9a-zA-Z]{10}")


def _gone(undo, *missing):
    """A cleanup that treats only the ``missing`` codes as already deleted."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _settle(read, pending, *, budget_s, what):
    """Poll ``read()`` until its status leaves ``pending``; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got["status"] not in pending:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {got['status']!r} after {budget_s}s")
        time.sleep(2)


def _delete_and_wait(delete, read):
    """Delete an AgentCore resource, then read until it is reported missing."""
    _gone(delete, "ResourceNotFoundException")()
    deadline = time.monotonic() + 180
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("AgentCore resource still readable 180s after its delete")
        time.sleep(2)


def _refusal(fn):
    """``(code, message)`` of the refused call; a success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted: target status {got.get('status')!r}")


def _target_names(control, gateway_id):
    names, token = [], None
    while True:
        page = control.list_gateway_targets(gatewayIdentifier=gateway_id,
                                            **({"nextToken": token} if token else {}))
        names.extend(t["name"] for t in page["items"])
        token = page.get("nextToken")
        if not token:
            return sorted(names)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateGatewayTarget for a REST API target that names the API but no stage is refused with
    a ValidationException and creates nothing; the same target naming its stage becomes READY.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-api-gateway.html
    """
    apigw = ctx.client("apigateway")
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")
    unchecked = ctx.client("bedrock-agentcore-control",
                           config=Config(parameter_validation=False))

    api = apigw.create_rest_api(name=ctx.unique_name("sim2real-xsvc-agtgt"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})
    api_id = api["id"]
    ctx.on_cleanup(_gone(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    assert _REST_API_ID.fullmatch(api_id), (
        f"CreateRestApi answered an id of length {len(api_id)} that is not [a-z0-9]{{10}}")
    items = apigw.create_resource(restApiId=api_id, parentId=api["rootResourceId"],
                                  pathPart="items")["id"]
    apigw.put_method(restApiId=api_id, resourceId=items, httpMethod="GET",
                     authorizationType="AWS_IAM", operationName="listItems")
    apigw.put_integration(restApiId=api_id, resourceId=items, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=items, httpMethod="GET",
                              statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=items, httpMethod="GET",
                                   statusCode="200",
                                   responseTemplates={"application/json": '{"items": []}'})
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)

    role = ctx.unique_name("sim2real-xsvc-agtgt")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    invoke = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "execute-api:Invoke",
        "Resource": f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}/{_STAGE}/*/*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="stage-invoke",
                        PolicyDocument=json.dumps(invoke))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=role, PolicyName="stage-invoke"),
                         "NoSuchEntity"))

    gateway = control.create_gateway(
        name=("sim2realagtgt" + ctx.unique_name("").replace("-", ""))[:48],
        roleArn=role_arn, protocolType="MCP", authorizerType="AWS_IAM",
        tags={"sim2real": CHECK})
    gateway_id = gateway["gatewayId"]
    ctx.on_cleanup(lambda: _delete_and_wait(
        lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
        lambda: control.get_gateway(gatewayIdentifier=gateway_id)))
    assert _GATEWAY_ID.fullmatch(gateway_id), (
        f"CreateGateway answered an id of length {len(gateway_id)} outside the GatewayId form")
    ready = _settle(lambda: control.get_gateway(gatewayIdentifier=gateway_id), {"CREATING"},
                    budget_s=240, what="gateway")
    assert ready["status"] == "READY", f"gateway settled at {ready['status']!r}, expected READY"

    tool_config = {"toolFilters": [{"filterPath": "/items", "methods": ["GET"]}]}
    creds = [{"credentialProviderType": "GATEWAY_IAM_ROLE"}]

    def target(**rest_api):
        return {"mcp": {"apiGateway": {**rest_api, "apiGatewayToolConfiguration": tool_config}}}

    got = _refusal(lambda: unchecked.create_gateway_target(
        gatewayIdentifier=gateway_id, name=_TARGET,
        targetConfiguration=target(restApiId=api_id),
        credentialProviderConfigurations=creds))
    want = ("ValidationException",
            "1 validation error detected: Value null at "
            "'targetConfiguration.mcp.apiGateway.stage' failed to satisfy constraint: "
            "Member must not be null")
    assert got == want, f"a REST API target without a stage was answered {got!r}, expected {want!r}"
    names = _target_names(control, gateway_id)
    assert names == [], f"the refused CreateGatewayTarget left targets {names!r} on the gateway"

    # The identical request with the stage named is accepted and settles READY.
    made = control.create_gateway_target(
        gatewayIdentifier=gateway_id, name=_TARGET,
        targetConfiguration=target(restApiId=api_id, stage=_STAGE),
        credentialProviderConfigurations=creds)
    target_id = made["targetId"]
    ctx.on_cleanup(lambda: _delete_and_wait(
        lambda: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id)))
    assert _TARGET_ID.fullmatch(target_id), (
        f"CreateGatewayTarget answered an id of length {len(target_id)} outside the TargetId form")
    settled = _settle(
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        {"CREATING", "UPDATING", "SYNCHRONIZING"}, budget_s=240, what="gateway target")
    assert settled["status"] == "READY", (
        f"the target naming stage {_STAGE!r} settled at {settled['status']!r}: "
        f"{settled.get('statusReasons')!r}")
    served = settled["targetConfiguration"]["mcp"]["apiGateway"]
    assert (served["restApiId"], served["stage"]) == (api_id, _STAGE), (
        f"GetGatewayTarget reports stage {served.get('stage')!r} on a REST API id that "
        f"{'matches' if served.get('restApiId') == api_id else 'differs'}")
    names = _target_names(control, gateway_id)
    assert names == [_TARGET], f"the gateway lists targets {names!r}, expected [{_TARGET!r}]"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
