"""rest-stage-target-without-stage-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-stage-target-without-stage-rejected"
GROUP = "overly-permissive"
SERVICES = ["apigateway", "bedrock-agentcore-control"]

_STAGE = "live"
_TARGET = "inventory"
_REST_API_ID = r"[a-z0-9]{10}"
_GATEWAY_ID = r"([0-9a-z]-?){1,100}-[0-9a-z]{10}"
_TARGET_ID = r"[0-9a-zA-Z]{10}"


def _shaped(value: str, pattern: str, what: str) -> str:
    """``value`` when it fully matches ``pattern``; raises naming its length otherwise."""
    assert re.fullmatch(pattern, value), (
        f"{what} of {len(value)} characters does not match {pattern}"
    )
    return value


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _settle(read, busy: set, *, budget_s: float, what: str) -> dict:
    """``read()`` until its status leaves ``busy``; raises when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got["status"] not in busy:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {got['status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _gone(delete, read, missing: str) -> None:
    """Delete, then read until the resource answers ``missing``."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != missing:
            raise
    for _ in range(75):
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == missing:
                return
            raise
        time.sleep(2)
    raise AssertionError("resource still readable 150s after its delete")


def _ignore(code: str, fn):
    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise
    return undo


def _target_names(control, gateway_id: str) -> list[str]:
    names, token = [], None
    while True:
        kw = {"gatewayIdentifier": gateway_id}
        if token:
            kw["nextToken"] = token
        page = control.list_gateway_targets(**kw)
        names.extend(t["name"] for t in page["items"])
        token = page.get("nextToken")
        if not token:
            return sorted(names)


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A gateway target for an API Gateway REST API is refused when it names no stage and creates
    nothing; the same target naming a deployed stage of that API becomes READY.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-add-target-api-target-config.html
    """
    apigw = ctx.client("apigateway")
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")
    # The request without its required stage must reach the service, not stop in the SDK.
    raw = ctx.client("bedrock-agentcore-control", config=Config(parameter_validation=False))

    api = apigw.create_rest_api(name=ctx.unique_name("sim2real-xsvc-inv"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})
    api_id = _shaped(api["id"], _REST_API_ID, "CreateRestApi returned an id")
    ctx.on_cleanup(_ignore("NotFoundException", lambda: apigw.delete_rest_api(restApiId=api_id)))
    res = apigw.create_resource(restApiId=api_id, parentId=api["rootResourceId"],
                                pathPart="items")["id"]
    apigw.put_method(restApiId=api_id, resourceId=res, httpMethod="GET",
                     authorizationType="AWS_IAM", operationName="listItems")
    apigw.put_integration(restApiId=api_id, resourceId=res, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=res, httpMethod="GET",
                              statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=res, httpMethod="GET",
                                   statusCode="200",
                                   responseTemplates={"application/json": '{"items": []}'})
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)

    role = ctx.unique_name("sim2real-xsvc-invrole")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_ignore("NoSuchEntity", lambda: iam.delete_role(RoleName=role)))
    _shaped(role_arn, rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}",
            "CreateRole returned an Arn")
    partition = role_arn.split(":")[1]
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "execute-api:Invoke",
        "Resource": f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}/{_STAGE}/*/*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="items-invoke", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_ignore("NoSuchEntity",
                           lambda: iam.delete_role_policy(RoleName=role, PolicyName="items-invoke")))

    gateway_id = control.create_gateway(
        name=("sim2realxsvcinv" + ctx.unique_name("").replace("-", ""))[:48],
        roleArn=role_arn, protocolType="MCP", authorizerType="AWS_IAM",
        tags={"sim2real": CHECK})["gatewayId"]
    _shaped(gateway_id, _GATEWAY_ID, "CreateGateway returned a gatewayId")
    ctx.on_cleanup(lambda g=gateway_id: _gone(
        lambda: control.delete_gateway(gatewayIdentifier=g),
        lambda: control.get_gateway(gatewayIdentifier=g), "ResourceNotFoundException"))
    gw = _settle(lambda: control.get_gateway(gatewayIdentifier=gateway_id), {"CREATING"},
                 budget_s=240, what="gateway")
    assert gw["status"] == "READY", f"gateway settled at {gw['status']!r}, expected 'READY'"

    tools = {"toolFilters": [{"filterPath": "/items", "methods": ["GET"]}]}
    creds = [{"credentialProviderType": "GATEWAY_IAM_ROLE"}]
    no_stage = {"mcp": {"apiGateway": {"restApiId": api_id, "apiGatewayToolConfiguration": tools}}}
    got = _refusal(lambda: raw.create_gateway_target(
        gatewayIdentifier=gateway_id, name=_TARGET, targetConfiguration=no_stage,
        credentialProviderConfigurations=creds))
    expected = ("ValidationException", "1 validation error detected: Value null at "
                 "'targetConfiguration.mcp.apiGateway.stage' failed to satisfy constraint: "
                 "Member must not be null")
    assert got == expected, (
        f"CreateGatewayTarget naming no stage answered {got!r}"
    )
    listed = _target_names(control, gateway_id)
    assert listed == [], f"the refused target left targets {listed!r} on the gateway"

    with_stage = {"mcp": {"apiGateway": {"restApiId": api_id, "stage": _STAGE,
                                         "apiGatewayToolConfiguration": tools}}}
    target_id = control.create_gateway_target(
        gatewayIdentifier=gateway_id, name=_TARGET, targetConfiguration=with_stage,
        credentialProviderConfigurations=creds)["targetId"]
    _shaped(target_id, _TARGET_ID, "CreateGatewayTarget returned a targetId")
    ctx.on_cleanup(lambda t=target_id: _gone(
        lambda: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=t),
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=t),
        "ResourceNotFoundException"))
    target = _settle(
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        {"CREATING", "UPDATING", "SYNCHRONIZING"}, budget_s=240, what="gateway target")
    assert target["status"] == "READY", (
        f"the target naming stage {_STAGE!r} settled at {target['status']!r}: "
        f"{target.get('statusReasons')!r}"
    )
    echoed = target["targetConfiguration"]["mcp"]["apiGateway"]
    assert (echoed["restApiId"], echoed["stage"]) == (api_id, _STAGE), (
        f"the target records stage {echoed.get('stage')!r} on a different or same API"
    )
    listed = _target_names(control, gateway_id)
    assert listed == [_TARGET], f"the gateway lists targets {listed!r}, expected [{_TARGET!r}]"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
