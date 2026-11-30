"""deploy-apigatewayv2-cfn-integration-getatt-integrationid-targets-the-route."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-apigatewayv2-cfn-integration-getatt-integrationid-targets-the-route"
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


def _body(api_name):
    """A WebSocket API whose $default route targets a MOCK integration named through
    Fn::GetAtt IntegrationId."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Reply": {"Type": "String"}},
        "Resources": {
            "Socket": {
                "Type": "AWS::ApiGatewayV2::Api",
                "Properties": {
                    "Name": api_name,
                    "ProtocolType": "WEBSOCKET",
                    "RouteSelectionExpression": "$request.body.action",
                },
            },
            "Canned": {
                "Type": "AWS::ApiGatewayV2::Integration",
                "Properties": {
                    "ApiId": {"Ref": "Socket"},
                    "IntegrationType": "MOCK",
                    "Description": {"Ref": "Reply"},
                    "RequestTemplates": {"$default": "{\"statusCode\": 200}"},
                    "TemplateSelectionExpression": "\\$default",
                },
            },
            "Fallback": {
                "Type": "AWS::ApiGatewayV2::Route",
                "Properties": {
                    "ApiId": {"Ref": "Socket"},
                    "RouteKey": "$default",
                    "Target": {"Fn::Join": [
                        "/", ["integrations", {"Fn::GetAtt": ["Canned", "IntegrationId"]}]
                    ]},
                },
            },
        },
        "Outputs": {
            "ApiId": {"Value": {"Ref": "Socket"}},
            "CannedRef": {"Value": {"Ref": "Canned"}},
            "CannedId": {"Value": {"Fn::GetAtt": ["Canned", "IntegrationId"]}},
        },
    })


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Fn::GetAtt IntegrationId of an ApiGatewayV2 Integration is the id the service minted: the
    Ref, GetIntegrations and the route's target all name it, and an in-place update keeps it.
    """
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    agw = ctx.client("apigatewayv2")
    first = ctx.unique_name("sim2real-xsvc-intid-one-")
    second = ctx.unique_name("sim2real-xsvc-intid-two-")
    body = _body(ctx.unique_name("sim2real-xsvc-intid-api-"))

    stack_id = _launch(ctx, cfn, ctx.unique_name("sim2real-xsvc-intid-stk-"), body,
                       Parameters=[{"ParameterKey": "Reply", "ParameterValue": first}])
    status = _settle(cfn, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"create ended {status!r}; failed resources {_failed_resources(cfn, stack_id)!r}"
    )
    out = _outputs(cfn, stack_id)
    api_id, integration_id = out["ApiId"], out["CannedId"]
    assert out["CannedRef"] == integration_id, (
        f"Ref {out['CannedRef']!r} differs from GetAtt IntegrationId {integration_id!r}"
    )
    listed = [(i["IntegrationId"], i["IntegrationType"], i.get("Description"))
              for i in agw.get_integrations(ApiId=api_id)["Items"]]
    assert listed == [(integration_id, "MOCK", first)], (
        f"GetIntegrations listed {listed!r}; expected only the GetAtt id, MOCK, first description"
    )
    targets = [(r["RouteKey"], r.get("Target")) for r in agw.get_routes(ApiId=api_id)["Items"]]
    assert targets == [("$default", f"integrations/{integration_id}")], (
        f"routes are {targets!r}; the GetAtt id should be the $default route's target"
    )

    cfn.update_stack(StackName=stack_id, UsePreviousTemplate=True,
                     Parameters=[{"ParameterKey": "Reply", "ParameterValue": second}])
    status = _settle(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}; failed resources {_failed_resources(cfn, stack_id)!r}"
    )
    assert _outputs(cfn, stack_id)["CannedId"] == integration_id, (
        "a Description edit changed the integration's GetAtt IntegrationId"
    )
    got = agw.get_integration(ApiId=api_id, IntegrationId=integration_id)
    assert (got["IntegrationType"], got.get("Description")) == ("MOCK", second), (
        f"after the update the integration reads {got['IntegrationType']!r}, "
        f"{got.get('Description')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
