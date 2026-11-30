"""deploy-resource-server-tags-property-update-rejected-rollback."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-resource-server-tags-property-update-rejected-rollback"
GROUP = "deploy"
SERVICES = ["cloudformation", "cognito-idp"]

_STACK_DEADLINE_S = 420.0


def _template(pool_name: str, identifier: str, server_name: str, with_tags: bool) -> str:
    """A Lite pool and a resource server; ``with_tags`` adds a Tags property the type lacks."""
    server = {"UserPoolId": {"Ref": "Catalog"}, "Identifier": identifier, "Name": server_name,
              "Scopes": [{"ScopeName": "orders.read", "ScopeDescription": "read orders"}]}
    if with_tags:
        server["Tags"] = [{"Key": "team", "Value": "fulfilment"}]
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Catalog": {
                "Type": "AWS::Cognito::UserPool",
                "Properties": {"UserPoolName": pool_name, "UserPoolTier": "LITE",
                               "AdminCreateUserConfig": {"AllowAdminCreateUserOnly": True}},
            },
            "Orders": {"Type": "AWS::Cognito::UserPoolResourceServer", "Properties": server},
        },
        "Outputs": {"PoolId": {"Value": {"Ref": "Catalog"}}},
    })


def _settle(cfn, stack_id: str) -> dict:
    """Poll the stack until its status is terminal (not in progress, not awaiting review)."""
    deadline = time.monotonic() + _STACK_DEADLINE_S
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        status = stack["StackStatus"]
        if not status.endswith("_IN_PROGRESS") and status != "REVIEW_IN_PROGRESS":
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {_STACK_DEADLINE_S}s")
        time.sleep(5)


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; any other end raises."""
    cfn.delete_stack(StackName=stack_id)
    final = _settle(cfn, stack_id)["StackStatus"]
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _server_status(cfn, stack_id: str) -> str:
    return cfn.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Orders"
    )["StackResourceDetail"]["ResourceStatus"]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An update adding Tags to a UserPoolResourceServer, a type with no tagging, rolls back and
    leaves the server untouched; the same update without Tags then applies in place.
    """
    cfn = ctx.client("cloudformation")
    idp = ctx.client("cognito-idp")
    stack_name = ctx.unique_name("sim2real-xsvc-rstags-")
    pool_name = ctx.unique_name("sim2real-xsvc-rstags-pool-")
    identifier = ctx.unique_name("orders-api-")

    stack_id = cfn.create_stack(
        StackName=stack_name,
        TemplateBody=_template(pool_name, identifier, "orders v1", with_tags=False),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(cfn, sid))
    created = _settle(cfn, stack_id)
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"stack create without Tags ended {created['StackStatus']!r}"
    )
    pool_id = {o["OutputKey"]: o["OutputValue"] for o in created["Outputs"]}["PoolId"]
    first = idp.describe_resource_server(UserPoolId=pool_id, Identifier=identifier)
    assert first["ResourceServer"]["Name"] == "orders v1", (
        f"created resource server reads {first['ResourceServer']!r}"
    )

    cfn.update_stack(
        StackName=stack_id,
        TemplateBody=_template(pool_name, identifier, "orders v2", with_tags=True),
    )
    rejected = _settle(cfn, stack_id)
    assert rejected["StackStatus"] == "UPDATE_ROLLBACK_COMPLETE", (
        f"an update adding Tags to the resource server ended {rejected['StackStatus']!r}"
    )
    assert _server_status(cfn, stack_id) == "UPDATE_COMPLETE", (
        f"after the rollback the server resource reads {_server_status(cfn, stack_id)!r}"
    )
    kept = idp.describe_resource_server(UserPoolId=pool_id, Identifier=identifier)
    assert kept["ResourceServer"]["Name"] == "orders v1", (
        f"the refused update must not rename the server, got {kept['ResourceServer']['Name']!r}"
    )

    cfn.update_stack(
        StackName=stack_id,
        TemplateBody=_template(pool_name, identifier, "orders v2", with_tags=False),
    )
    applied = _settle(cfn, stack_id)
    assert applied["StackStatus"] == "UPDATE_COMPLETE", (
        f"the same update without Tags ended {applied['StackStatus']!r}"
    )
    renamed = idp.describe_resource_server(UserPoolId=pool_id, Identifier=identifier)
    assert renamed["ResourceServer"]["Name"] == "orders v2", (
        f"the update without Tags should rename the server, got {renamed['ResourceServer']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
