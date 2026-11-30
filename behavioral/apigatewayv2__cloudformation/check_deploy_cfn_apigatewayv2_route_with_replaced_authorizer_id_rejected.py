"""deploy-cfn-apigatewayv2-route-with-replaced-authorizer-id-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-apigatewayv2-route-with-replaced-authorizer-id-rejected"
GROUP = "deploy"
SERVICES = ["apigatewayv2", "cloudformation"]

#: Guards against a stack operation that never finishes.
_CEILING_S = 600.0
_GAP_S = 3.0
_LABELS = [{"Key": "sim2real", "Value": CHECK}]
_KEY = "GET /orders"


def _layout(stem: str, bound_to: str) -> str:
    """HTTP APIs ``Before`` and ``After``, a user pool, and a JWT authorizer on ``bound_to``."""
    resources = {
        name: {
            "Type": "AWS::ApiGatewayV2::Api",
            "Properties": {
                "Name": f"{stem}-{name.lower()}",
                "ProtocolType": "HTTP",
                "DisableExecuteApiEndpoint": True,
                "Tags": {"sim2real": CHECK},
            },
        }
        for name in ("Before", "After")
    }
    resources["Pool"] = {
        "Type": "AWS::Cognito::UserPool",
        "Properties": {"UserPoolName": f"{stem}-idp", "UserPoolTags": {"sim2real": CHECK}},
    }
    resources["TokenCheck"] = {
        "Type": "AWS::ApiGatewayV2::Authorizer",
        "Properties": {
            "ApiId": {"Ref": bound_to},
            "AuthorizerType": "JWT",
            "Name": "token-check",
            "IdentitySource": ["$request.header.Authorization"],
            "JwtConfiguration": {
                "Audience": ["orders-client"],
                "Issuer": {"Fn::GetAtt": ["Pool", "ProviderURL"]},
            },
        },
    }
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources})


def _done(cfn, stack_id: str) -> str:
    """Where the stack lands once nothing is in progress."""
    give_up = time.monotonic() + _CEILING_S
    while True:
        cur = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not cur.endswith("_IN_PROGRESS"):
            return cur
        if time.monotonic() > give_up:
            raise AssertionError(f"stack sat at {cur!r} longer than {_CEILING_S}s")
        time.sleep(_GAP_S)


def _resource_id(cfn, stack_id: str, logical: str) -> str:
    row = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId=logical)
    return row["StackResourceDetail"]["PhysicalResourceId"]


def _denial(fn) -> tuple:
    """(code, message) ``fn`` is refused with; acceptance raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _routes(agw, api_id: str) -> list:
    seen, token = [], None
    while True:
        page = agw.get_routes(ApiId=api_id, **({"NextToken": token} if token else {}))
        seen += [(r["RouteKey"], r.get("AuthorizerId")) for r in page.get("Items", [])]
        token = page.get("NextToken")
        if not token:
            return sorted(seen, key=str)


def _route_gone(agw, api_id: str, route_id: str) -> None:
    try:
        agw.delete_route(ApiId=api_id, RouteId=route_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _stack_gone(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once an ApiId change replaces a JWT authorizer, a route on the new API naming the old
    authorizer id is refused and absent, and the same route with the new id is created.
    """
    cfn = ctx.client("cloudformation")
    agw = ctx.client("apigatewayv2")
    stem = ctx.unique_name("sim2real-xsvc-az-")
    stack = ctx.unique_name("sim2real-xsvc-azstk-")

    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=_layout(stem, "Before"), Tags=_LABELS
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _stack_gone(cfn, sid))
    cur = _done(cfn, stack_id)
    assert cur == "CREATE_COMPLETE", f"the create landed at {cur!r}"
    old_id = _resource_id(cfn, stack_id, "TokenCheck")
    after_api = _resource_id(cfn, stack_id, "After")

    cfn.update_stack(StackName=stack_id, TemplateBody=_layout(stem, "After"))
    cur = _done(cfn, stack_id)
    assert cur == "UPDATE_COMPLETE", f"the ApiId update landed at {cur!r}"
    new_id = _resource_id(cfn, stack_id, "TokenCheck")
    assert new_id != old_id, "the ApiId change must mint a new authorizer id"

    code, msg = _denial(
        lambda: agw.create_route(
            ApiId=after_api, RouteKey=_KEY, AuthorizationType="JWT", AuthorizerId=old_id
        )
    )
    want = (
        "BadRequestException",
        "Invalid authorizer ID specified. Setting the authorization type to JWT requires a valid"
        " JWT authorizer.",
    )
    assert (code, msg) == want, (
        f"a route naming the replaced authorizer answered {code!r}: {msg!r}"
    )
    assert _routes(agw, after_api) == [], "the refused route must not exist"

    made = agw.create_route(
        ApiId=after_api, RouteKey=_KEY, AuthorizationType="JWT", AuthorizerId=new_id
    )
    ctx.on_cleanup(lambda rid=made["RouteId"]: _route_gone(agw, after_api, rid))
    assert _routes(agw, after_api) == [(_KEY, new_id)], (
        f"the new API lists {len(_routes(agw, after_api))} route(s), expected one on the new id"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
