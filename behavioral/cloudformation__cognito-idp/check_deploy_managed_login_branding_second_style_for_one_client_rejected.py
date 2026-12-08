"""deploy-managed-login-branding-second-style-for-one-client-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-managed-login-branding-second-style-for-one-client-rejected"
GROUP = "cloudformation"
SERVICES = ["cloudformation", "cognito-idp"]

_DONE = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_ROLLBACK_FAILED",
})
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_POOL_ID = re.compile(r"^[\w-]+_[0-9a-zA-Z]+$")


def _settle(cfn, stack_id: str, budget_s: float = 900.0) -> dict:
    """Read the stack until its status is terminal."""
    give_up = time.monotonic() + budget_s
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if stack["StackStatus"] in _DONE:
            return stack
        if time.monotonic() > give_up:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {budget_s}s")
        time.sleep(2)


def _drop_stack(cfn, stack_id: str) -> None:
    """Delete the stack and require it to reach DELETE_COMPLETE."""
    cfn.delete_stack(StackName=stack_id)
    final = _settle(cfn, stack_id)
    if final["StackStatus"] != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final['StackStatus']!r}")


def _failed_resources(cfn, stack_id: str) -> list:
    """Logical ids whose create failed during the latest operation."""
    events = cfn.describe_stack_events(StackName=stack_id)["StackEvents"]
    return sorted({e["LogicalResourceId"] for e in events
                   if e["ResourceStatus"] == "CREATE_FAILED"})


def _template(name: str, second_on: str | None) -> str:
    """One pool with two clients and a domain; ``First`` styles AppOne, ``Second`` styles
    ``second_on`` when given."""
    resources = {
        "Pool": {"Type": "AWS::Cognito::UserPool", "Properties": {
            "UserPoolName": f"{name}-pool",
            "UserPoolTier": "ESSENTIALS",
            "UserPoolTags": {"sim2real": CHECK},
        }},
        "AppOne": {"Type": "AWS::Cognito::UserPoolClient", "Properties": {
            "UserPoolId": {"Ref": "Pool"}, "ClientName": f"{name}-one",
        }},
        "AppTwo": {"Type": "AWS::Cognito::UserPoolClient", "Properties": {
            "UserPoolId": {"Ref": "Pool"}, "ClientName": f"{name}-two",
        }},
        "Domain": {"Type": "AWS::Cognito::UserPoolDomain", "Properties": {
            "UserPoolId": {"Ref": "Pool"}, "Domain": name, "ManagedLoginVersion": 2,
        }},
        "First": {"Type": "AWS::Cognito::ManagedLoginBranding", "DependsOn": "Domain",
                  "Properties": {"UserPoolId": {"Ref": "Pool"}, "ClientId": {"Ref": "AppOne"},
                                 "UseCognitoProvidedValues": True}},
    }
    outputs = {
        "PoolOut": {"Value": {"Ref": "Pool"}},
        "AppOneOut": {"Value": {"Ref": "AppOne"}},
        "AppTwoOut": {"Value": {"Ref": "AppTwo"}},
        "FirstOut": {"Value": {"Fn::GetAtt": ["First", "ManagedLoginBrandingId"]}},
    }
    if second_on:
        resources["Second"] = {
            "Type": "AWS::Cognito::ManagedLoginBranding", "DependsOn": "First",
            "Properties": {"UserPoolId": {"Ref": "Pool"}, "ClientId": {"Ref": second_on},
                           "UseCognitoProvidedValues": True},
        }
        outputs["SecondOut"] = {"Value": {"Fn::GetAtt": ["Second", "ManagedLoginBrandingId"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _outputs(stack: dict) -> dict:
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


@tags("axis:rejection", "cap:c2", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An app client holds one managed login style: an update adding a second style for the same
    client fails and rolls back, leaving the first style in place, while the same second style on
    another client of the pool deploys."""
    cfn, idp = ctx.client("cloudformation"), ctx.client("cognito-idp")
    name = ctx.unique_name("sim2real-xsvc-mlb2-").lower()

    stack_id = cfn.create_stack(
        StackName=name, TemplateBody=_template(name, None),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cfn, sid))
    created = _settle(cfn, stack_id)
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"the one-style deploy ended {created['StackStatus']!r}"
    )
    out = _outputs(created)
    pool_id, app_one, app_two, first = (out.get(k, "") for k in
                                        ("PoolOut", "AppOneOut", "AppTwoOut", "FirstOut"))
    assert _POOL_ID.match(pool_id), f"Ref of the pool was {pool_id!r}"
    assert _UUID.match(first), f"Fn::GetAtt of the first style was {first!r}"

    cfn.update_stack(StackName=stack_id, TemplateBody=_template(name, "AppOne"))
    refused = _settle(cfn, stack_id)
    assert refused["StackStatus"] == "UPDATE_ROLLBACK_COMPLETE", (
        f"adding a second style to the styled client ended {refused['StackStatus']!r}"
    )
    assert _failed_resources(cfn, stack_id) == ["Second"], (
        f"the resources whose create failed were {_failed_resources(cfn, stack_id)!r}"
    )
    kept = _outputs(refused)
    assert ("SecondOut" not in kept, kept.get("FirstOut")) == (True, first), (
        f"after the rollback the outputs are {sorted(kept)!r}, first style {kept.get('FirstOut')!r}"
    )
    on_one = idp.describe_managed_login_branding_by_client(
        UserPoolId=pool_id, ClientId=app_one)["ManagedLoginBranding"]
    assert on_one["ManagedLoginBrandingId"] == first, (
        f"the styled client now carries style {on_one['ManagedLoginBrandingId']!r}"
    )

    cfn.update_stack(StackName=stack_id, TemplateBody=_template(name, "AppTwo"))
    allowed = _settle(cfn, stack_id)
    assert allowed["StackStatus"] == "UPDATE_COMPLETE", (
        f"the second style on the unstyled client ended {allowed['StackStatus']!r}"
    )
    second = _outputs(allowed).get("SecondOut", "")
    assert _UUID.match(second) and second != first, (
        f"the second client's style id was {second!r}"
    )
    on_two = idp.describe_managed_login_branding_by_client(
        UserPoolId=pool_id, ClientId=app_two)["ManagedLoginBranding"]
    assert (on_two["ManagedLoginBrandingId"], on_two["UserPoolId"]) == (second, pool_id), (
        f"the second client carries style {on_two['ManagedLoginBrandingId']!r} in pool "
        f"{on_two['UserPoolId']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
