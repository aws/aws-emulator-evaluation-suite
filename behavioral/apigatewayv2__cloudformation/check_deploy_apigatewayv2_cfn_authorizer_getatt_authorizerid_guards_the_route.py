"""deploy-apigatewayv2-cfn-authorizer-getatt-authorizerid-guards-the-route."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-apigatewayv2-cfn-authorizer-getatt-authorizerid-guards-the-route"
GROUP = "deploy"
SERVICES = ["apigatewayv2", "cloudformation"]

_SETTLED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})


def _settle(cfn, stack_id, settled=_SETTLED, limit_s=420.0):
    """Poll the stack every 3 s until its status is one of ``settled``; return that status."""
    give_up = time.monotonic() + limit_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in settled:
            return status
        if time.monotonic() > give_up:
            raise AssertionError(f"stack still {status!r} after {limit_s:.0f}s")
        time.sleep(3)


def _remove_stack(cfn, name, holder):
    """Delete the stack named ``name`` and wait for DELETE_COMPLETE; raise on any other end.

    A name CloudFormation never accepted has nothing to delete.
    """
    stack_id = holder.get("id")
    if stack_id is None:
        try:
            stack_id = cfn.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err["Message"]) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status != "DELETE_IN_PROGRESS":
        _settle(cfn, stack_id)
    cfn.delete_stack(StackName=stack_id)
    status = _settle(cfn, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"})
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _launch(ctx, cfn, name, body, **extra):
    """CreateStack tagged sim2real=<name>, its delete registered before the call is sent."""
    holder = {}
    ctx.on_cleanup(lambda: _remove_stack(cfn, name, holder))
    holder["id"] = cfn.create_stack(
        StackName=name, TemplateBody=body, Tags=[{"Key": "sim2real", "Value": name}], **extra
    )["StackId"]
    return holder["id"]


def _outputs(cfn, stack_id):
    stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def _failed_resources(cfn, stack_id):
    """(logical id, status) of every resource event that ended in a failure, for messages."""
    pages = cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id)
    return [(e["LogicalResourceId"], e["ResourceStatus"]) for p in pages
            for e in p["StackEvents"] if e["ResourceStatus"].endswith("_FAILED")]


def _body(api_name, pool_name):
    """An HTTP API with a JWT authorizer, issued by a user pool the template owns, guarding one
    route through Fn::GetAtt AuthorizerId; the authorizer's Name is a parameter."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"GuardName": {"Type": "String"}},
        "Resources": {
            "Issuer": {
                "Type": "AWS::Cognito::UserPool",
                "Properties": {"UserPoolName": pool_name},
            },
            "Http": {
                "Type": "AWS::ApiGatewayV2::Api",
                "Properties": {"Name": api_name, "ProtocolType": "HTTP"},
            },
            "Guard": {
                "Type": "AWS::ApiGatewayV2::Authorizer",
                "Properties": {
                    "ApiId": {"Ref": "Http"},
                    "Name": {"Ref": "GuardName"},
                    "AuthorizerType": "JWT",
                    "IdentitySource": ["$request.header.Authorization"],
                    "JwtConfiguration": {
                        "Audience": ["sim2real-guard-audience"],
                        "Issuer": {"Fn::Sub":
                                   "https://cognito-idp.${AWS::Region}.amazonaws.com/${Issuer}"},
                    },
                },
            },
            "Orders": {
                "Type": "AWS::ApiGatewayV2::Route",
                "Properties": {
                    "ApiId": {"Ref": "Http"},
                    "RouteKey": "GET /orders",
                    "AuthorizationType": "JWT",
                    "AuthorizerId": {"Fn::GetAtt": ["Guard", "AuthorizerId"]},
                },
            },
        },
        "Outputs": {
            "ApiId": {"Value": {"Ref": "Http"}},
            "GuardRef": {"Value": {"Ref": "Guard"}},
            "GuardId": {"Value": {"Fn::GetAtt": ["Guard", "AuthorizerId"]}},
        },
    })


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Fn::GetAtt AuthorizerId of an ApiGatewayV2 Authorizer is the id the service minted: the Ref,
    GetAuthorizers and the guarded route all name it, and renaming the authorizer keeps it.
    """
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    agw = ctx.client("apigatewayv2")
    first = ctx.unique_name("sim2real-xsvc-authid-one-")
    second = ctx.unique_name("sim2real-xsvc-authid-two-")
    body = _body(ctx.unique_name("sim2real-xsvc-authid-api-"),
                 ctx.unique_name("sim2real-xsvc-authid-pool-"))

    stack_id = _launch(ctx, cfn, ctx.unique_name("sim2real-xsvc-authid-stk-"), body,
                       Parameters=[{"ParameterKey": "GuardName", "ParameterValue": first}])
    status = _settle(cfn, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"create ended {status!r}; failed resources {_failed_resources(cfn, stack_id)!r}"
    )
    out = _outputs(cfn, stack_id)
    api_id, authorizer_id = out["ApiId"], out["GuardId"]
    assert out["GuardRef"] == authorizer_id, (
        f"Ref {out['GuardRef']!r} differs from GetAtt AuthorizerId {authorizer_id!r}"
    )
    listed = [(a["AuthorizerId"], a["AuthorizerType"], a["Name"])
              for a in agw.get_authorizers(ApiId=api_id)["Items"]]
    assert listed == [(authorizer_id, "JWT", first)], (
        f"GetAuthorizers listed {listed!r}; expected only the GetAtt id, JWT, first name"
    )
    routes = [(r["RouteKey"], r.get("AuthorizationType"), r.get("AuthorizerId"))
              for r in agw.get_routes(ApiId=api_id)["Items"]]
    assert routes == [("GET /orders", "JWT", authorizer_id)], (
        f"routes are {routes!r}; the GetAtt id should guard GET /orders"
    )

    cfn.update_stack(StackName=stack_id, UsePreviousTemplate=True,
                     Parameters=[{"ParameterKey": "GuardName", "ParameterValue": second}])
    status = _settle(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}; failed resources {_failed_resources(cfn, stack_id)!r}"
    )
    assert _outputs(cfn, stack_id)["GuardId"] == authorizer_id, (
        "renaming the authorizer changed its GetAtt AuthorizerId"
    )
    got = agw.get_authorizer(ApiId=api_id, AuthorizerId=authorizer_id)
    assert (got["AuthorizerType"], got["Name"]) == ("JWT", second), (
        f"after the rename the authorizer reads {got['AuthorizerType']!r}, {got['Name']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
