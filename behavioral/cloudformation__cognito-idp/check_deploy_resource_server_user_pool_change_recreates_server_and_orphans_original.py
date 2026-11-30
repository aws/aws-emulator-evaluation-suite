"""deploy-resource-server-user-pool-change-recreates-server-and-orphans-original."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-resource-server-user-pool-change-recreates-server-and-orphans-original"
GROUP = "deploy"
SERVICES = ["cloudformation", "cognito-idp"]

_STACK_DEADLINE_S = 420.0
_SCOPES = [{"ScopeName": "invoices.read", "ScopeDescription": "read invoices"},
           {"ScopeName": "invoices.write", "ScopeDescription": "write invoices"}]


def _template(prefix: str, identifier: str, home: str) -> str:
    """Two Lite pools and one resource server that lives in the pool named by ``home``."""
    def pool(suffix: str) -> dict:
        return {"Type": "AWS::Cognito::UserPool",
                "Properties": {"UserPoolName": f"{prefix}-{suffix}", "UserPoolTier": "LITE",
                               "AdminCreateUserConfig": {"AllowAdminCreateUserOnly": True}}}

    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Ledger": pool("ledger"),
            "Archive": pool("archive"),
            "Billing": {
                "Type": "AWS::Cognito::UserPoolResourceServer",
                "Properties": {"UserPoolId": {"Ref": home}, "Identifier": identifier,
                               "Name": "billing api", "Scopes": _SCOPES},
            },
        },
        "Outputs": {
            "LedgerId": {"Value": {"Ref": "Ledger"}},
            "ArchiveId": {"Value": {"Ref": "Archive"}},
            "ServerRef": {"Value": {"Ref": "Billing"}},
        },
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


def _drop_client(idp, pool_id: str, client_id: str) -> None:
    """Delete the app client; one whose pool is already gone counts as deleted."""
    try:
        idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _outputs(stack: dict) -> dict:
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _machine_client(idp, pool_id: str, scope: str, name: str) -> dict:
    return idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=name, GenerateSecret=True,
        AllowedOAuthFlows=["client_credentials"], AllowedOAuthFlowsUserPoolClient=True,
        AllowedOAuthScopes=[scope],
    )["UserPoolClient"]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation",
      "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack update that points a UserPoolResourceServer at another pool creates it there and
    leaves the original in the first pool; the stack tracks only the new one by its Identifier.
    """
    cfn = ctx.client("cloudformation")
    idp = ctx.client("cognito-idp")
    stack_name = ctx.unique_name("sim2real-xsvc-rsmove-")
    prefix = ctx.unique_name("sim2real-xsvc-rsmove-")
    identifier = f"https://{ctx.unique_name('billing-')}.example.com"
    scope = f"{identifier}/invoices.read"

    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_template(prefix, identifier, "Ledger"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(cfn, sid))
    created = _settle(cfn, stack_id)
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"stack create ended {created['StackStatus']!r}"
    )
    out = _outputs(created)
    ledger, archive = out["LedgerId"], out["ArchiveId"]
    assert out["ServerRef"] == identifier, (
        f"Ref of the resource server should be its Identifier {identifier!r}, "
        f"got {out['ServerRef']!r}"
    )
    original = idp.describe_resource_server(UserPoolId=ledger, Identifier=identifier)
    assert original["ResourceServer"]["Name"] == "billing api", (
        f"resource server in the first pool reads {original['ResourceServer']!r}"
    )

    cfn.update_stack(StackName=stack_id,
                     TemplateBody=_template(prefix, identifier, "Archive"))
    updated = _settle(cfn, stack_id)
    assert updated["StackStatus"] == "UPDATE_COMPLETE", (
        f"pool change update ended {updated['StackStatus']!r}"
    )
    out = _outputs(updated)
    assert (out["LedgerId"], out["ArchiveId"], out["ServerRef"]) == (ledger, archive, identifier), (
        "moving the resource server must keep both pools and the Identifier as its Ref"
    )
    physical = cfn.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Billing"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == identifier, (
        f"the stack should track the server by its Identifier, got a physical id of "
        f"{len(physical)} characters"
    )

    moved = idp.describe_resource_server(UserPoolId=archive, Identifier=identifier)["ResourceServer"]
    assert moved["Name"] == "billing api", f"moved resource server reads {moved!r}"
    assert sorted(s["ScopeName"] for s in moved["Scopes"]) == ["invoices.read", "invoices.write"], (
        f"moved resource server should carry both declared scopes, got {moved['Scopes']!r}"
    )
    left = idp.describe_resource_server(UserPoolId=ledger, Identifier=identifier)["ResourceServer"]
    assert (left["Name"], left["Scopes"]) == ("billing api", moved["Scopes"]), (
        f"the original pool should still hold the server it started with, got {left!r}"
    )

    idp.delete_resource_server(UserPoolId=ledger, Identifier=identifier)
    gone = _refusal(lambda: idp.describe_resource_server(UserPoolId=ledger, Identifier=identifier))
    assert gone == ("ResourceNotFoundException", f"{identifier} does not exist in user pool {ledger}."), (
        f"reading the deleted original answered {gone!r}"
    )
    refused = _refusal(lambda: _machine_client(idp, ledger, scope, "billing-worker"))
    assert refused == ("ScopeDoesNotExistException", f"Invalid scope requested: {scope}"), (
        f"a client in the original pool asking for the deleted scope answered {refused!r}"
    )
    listed = [c["ClientName"] for c in
              idp.list_user_pool_clients(UserPoolId=ledger, MaxResults=60)["UserPoolClients"]]
    assert listed == [], f"the refused client must not exist in the original pool, got {listed!r}"

    granted = _machine_client(idp, archive, scope, "billing-worker")
    ctx.on_cleanup(lambda c=granted["ClientId"]: _drop_client(idp, archive, c))
    assert granted["AllowedOAuthScopes"] == [scope], (
        f"a client in the new pool should be granted {scope!r}, got {granted['AllowedOAuthScopes']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
