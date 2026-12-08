"""deploy-managed-login-branding-moved-to-another-pool-is-replaced."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-managed-login-branding-moved-to-another-pool-is-replaced"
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


def _failure_reasons(cfn, stack_id: str) -> list:
    """The failed resource events, for a readable assertion message."""
    events = cfn.describe_stack_events(StackName=stack_id)["StackEvents"]
    return [(e["LogicalResourceId"], e["ResourceStatus"], e.get("ResourceStatusReason"))
            for e in events if e["ResourceStatus"].endswith("FAILED")]


def _pool_side(suffix: str, name: str) -> dict:
    """A pool, an app client and a prefix domain, the three a branding style hangs on."""
    return {
        f"Pool{suffix}": {"Type": "AWS::Cognito::UserPool", "Properties": {
            "UserPoolName": f"{name}-pool-{suffix.lower()}",
            "UserPoolTier": "ESSENTIALS",
            "UserPoolTags": {"sim2real": CHECK},
        }},
        f"App{suffix}": {"Type": "AWS::Cognito::UserPoolClient", "Properties": {
            "UserPoolId": {"Ref": f"Pool{suffix}"},
            "ClientName": f"{name}-app-{suffix.lower()}",
        }},
        f"Domain{suffix}": {"Type": "AWS::Cognito::UserPoolDomain", "Properties": {
            "UserPoolId": {"Ref": f"Pool{suffix}"},
            "Domain": f"{name}-{suffix.lower()}",
            "ManagedLoginVersion": 2,
        }},
    }


def _template(name: str, owner: str) -> str:
    resources = {**_pool_side("A", name), **_pool_side("B", name)}
    resources["Style"] = {
        "Type": "AWS::Cognito::ManagedLoginBranding",
        "DependsOn": ["DomainA", "DomainB"],
        "Properties": {
            "UserPoolId": {"Ref": f"Pool{owner}"},
            "ClientId": {"Ref": f"App{owner}"},
            "UseCognitoProvidedValues": True,
        },
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": {
            "PoolAOut": {"Value": {"Ref": "PoolA"}},
            "PoolBOut": {"Value": {"Ref": "PoolB"}},
            "AppAOut": {"Value": {"Ref": "AppA"}},
            "AppBOut": {"Value": {"Ref": "AppB"}},
            "StyleIdOut": {"Value": {"Fn::GetAtt": ["Style", "ManagedLoginBrandingId"]}},
        },
    })


def _outputs(stack: dict) -> dict:
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UserPoolId of a ManagedLoginBranding is create-only: pointing the style at another pool and
    its client replaces it with a new style id on that client, and the old style is gone from the
    first pool while its client stays."""
    cfn, idp = ctx.client("cloudformation"), ctx.client("cognito-idp")
    name = ctx.unique_name("sim2real-xsvc-mlb-").lower()

    stack_id = cfn.create_stack(
        StackName=name, TemplateBody=_template(name, "A"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cfn, sid))

    created = _settle(cfn, stack_id)
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"the first deploy ended {created['StackStatus']!r}: {_failure_reasons(cfn, stack_id)!r}"
    )
    out = _outputs(created)
    pool_a, pool_b, app_a, app_b = (out.get(k, "") for k in ("PoolAOut", "PoolBOut", "AppAOut",
                                                            "AppBOut"))
    first_style = out.get("StyleIdOut", "")
    assert _POOL_ID.match(pool_a) and _POOL_ID.match(pool_b) and pool_a != pool_b, (
        f"the two pool Refs were {pool_a!r} and {pool_b!r}"
    )
    assert _UUID.match(first_style), f"Fn::GetAtt ManagedLoginBrandingId was {first_style!r}"
    on_a = idp.describe_managed_login_branding_by_client(
        UserPoolId=pool_a, ClientId=app_a)["ManagedLoginBranding"]
    assert (on_a["ManagedLoginBrandingId"], on_a["UserPoolId"]) == (first_style, pool_a), (
        f"the first client's style is {on_a['ManagedLoginBrandingId']!r} in pool "
        f"{on_a['UserPoolId']!r}"
    )

    cfn.update_stack(StackName=stack_id, TemplateBody=_template(name, "B"))
    updated = _settle(cfn, stack_id)
    assert updated["StackStatus"] == "UPDATE_COMPLETE", (
        f"moving the style to the second pool ended {updated['StackStatus']!r}: "
        f"{_failure_reasons(cfn, stack_id)!r}"
    )
    after = _outputs(updated)
    second_style = after.get("StyleIdOut", "")
    assert _UUID.match(second_style), f"Fn::GetAtt ManagedLoginBrandingId was {second_style!r}"
    assert second_style != first_style, "the move kept the style id: it was not replaced"
    physical = cfn.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Style")["StackResourceDetail"]["PhysicalResourceId"]
    assert second_style in physical and first_style not in physical, (
        f"the stack's Style resource now has physical id {physical!r}"
    )

    on_b = idp.describe_managed_login_branding_by_client(
        UserPoolId=pool_b, ClientId=app_b)["ManagedLoginBranding"]
    assert (on_b["ManagedLoginBrandingId"], on_b["UserPoolId"]) == (second_style, pool_b), (
        f"the second client's style is {on_b['ManagedLoginBrandingId']!r} in pool "
        f"{on_b['UserPoolId']!r}"
    )
    old = _refusal(lambda: idp.describe_managed_login_branding(
        UserPoolId=pool_a, ManagedLoginBrandingId=first_style))
    assert old == ("ResourceNotFoundException", "ManagedLoginBranding does not exist."), (
        f"DescribeManagedLoginBranding of the replaced style gave {old!r}"
    )
    still = idp.describe_user_pool_client(UserPoolId=pool_a, ClientId=app_a)["UserPoolClient"]
    assert still["ClientId"] == app_a, "the first pool's client went with the replaced style"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
