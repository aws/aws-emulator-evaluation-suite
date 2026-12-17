"""deploy-identity-pool-getatt-name-is-service-set-and-template-name-ignored."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-identity-pool-getatt-name-is-service-set-and-template-name-ignored"
GROUP = "deploy"
SERVICES = ["cloudformation", "cognito-identity"]

# CloudFormation helpers

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


# The templates and the run

_POOL_ID = re.compile(r"[a-z]{2}(-[a-z]+)+-\d:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _generated_name(logical_id):
    """A pool name the deploy chooses: the resource's logical id, an underscore, 12 alphanumerics."""
    return re.compile(rf"{logical_id}_[A-Za-z0-9]{{12}}")


def _pool(props):
    return {"Type": "AWS::Cognito::IdentityPool",
            "Properties": {"AllowUnauthenticatedIdentities": False, **props}}


def _outputs(*logical_ids):
    out = {}
    for lid in logical_ids:
        out[f"{lid}Ref"] = {"Value": {"Ref": lid}}
        out[f"{lid}Name"] = {"Value": {"Fn::GetAtt": [lid, "Name"]}}
    return out


def _own_pools(ci, ids):
    """``{id: name}`` of the listed pools whose id is in ``ids``, read across every page."""
    pools = paginate(ci, "list_identity_pools", "IdentityPools", MaxResults=60)
    return {p["IdentityPoolId"]: p["IdentityPoolName"] for p in pools if p["IdentityPoolId"] in ids}


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Fn::GetAtt Name of an identity pool is the name Cognito holds: the template's IdentityPoolName,
    or a service-chosen one when it is omitted; a Name the template sets itself is not applied.
    """
    cf = ctx.client("cloudformation")
    ci = ctx.client("cognito-identity")
    chosen = ctx.unique_name("sim2real-xsvc-cfnname-")
    planted = ctx.unique_name("sim2real-xsvc-cfnname-planted-")

    stack = ctx.unique_name("sim2real-xsvc-cfnname-a-")
    stack_id = create_stack(ctx, cf, stack, json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Named": _pool({"IdentityPoolName": chosen,
                            "IdentityPoolTags": [{"Key": "sim2real-label", "Value": chosen}]}),
            "Unnamed": _pool({}),
        },
        "Outputs": _outputs("Named", "Unnamed"),
    }))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    named_id, unnamed_id = out["NamedRef"], out["UnnamedRef"]
    for pid in (named_id, unnamed_id):
        assert _POOL_ID.fullmatch(pid) and pid.startswith(f"{ctx.region}:"), (
            f"pool Ref {pid!r} is not <region>:<guid>"
        )
    assert named_id != unnamed_id, f"two pools share the Ref {named_id!r}"

    named = ci.describe_identity_pool(IdentityPoolId=named_id)
    got = (out["NamedName"], named["IdentityPoolName"], named["AllowUnauthenticatedIdentities"],
           named.get("IdentityPoolTags"))
    want = (chosen, chosen, False, {
        "sim2real-label": chosen, "sim2real": stack, "aws:cloudformation:logical-id": "Named",
        "aws:cloudformation:stack-id": stack_id, "aws:cloudformation:stack-name": stack,
    })
    assert got == want, f"named pool GetAtt Name/name/guest/tags {got!r}, expected {want!r}"

    unnamed = ci.describe_identity_pool(IdentityPoolId=unnamed_id)
    generated = unnamed["IdentityPoolName"]
    assert out["UnnamedName"] == generated, (
        f"GetAtt Name {out['UnnamedName']!r} differs from the service's name {generated!r}"
    )
    assert _generated_name("Unnamed").fullmatch(generated), (
        f"the unnamed pool is named {generated!r}, not Unnamed_ and 12 alphanumerics"
    )

    # Ref against an independent paginated listing, which also carries each pool's name.
    want_listed = {named_id: chosen, unnamed_id: generated}
    listed = until(lambda: _own_pools(ci, set(want_listed)), lambda got: got == want_listed)
    assert listed == want_listed, f"ListIdentityPools gave {listed!r}, expected {want_listed!r}"

    # Name is read-only: a template that sets it deploys, and the pool carries a name of its own.
    other = ctx.unique_name("sim2real-xsvc-cfnname-b-")
    other_id = create_stack(ctx, cf, other, json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Planted": _pool({"Name": planted})},
        "Outputs": _outputs("Planted"),
    }))
    status = wait_stack(cf, other_id)
    assert status == "CREATE_COMPLETE", (
        f"stack setting Name ended {status!r}: {decisive_rows(stack_events(cf, other_id))!r}"
    )
    other_out = stack_outputs(cf, other_id)
    planted_id = other_out["PlantedRef"]
    held = ci.describe_identity_pool(IdentityPoolId=planted_id)["IdentityPoolName"]
    assert _generated_name("Planted").fullmatch(held), (
        f"with Name {planted!r} in the template, the pool is named {held!r}, "
        "not Planted_ and 12 alphanumerics"
    )
    assert other_out["PlantedName"] == held, (
        f"GetAtt Name {other_out['PlantedName']!r} differs from the service's name {held!r}"
    )

    delete_stack(cf, stack_id)
    delete_stack(cf, other_id)
    for pid in (named_id, unnamed_id, planted_id):
        try:
            left = ci.describe_identity_pool(IdentityPoolId=pid)
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            assert got == ("ResourceNotFoundException", f"IdentityPool '{pid}' not found."), (
                f"DescribeIdentityPool after the stack delete gave {got!r}"
            )
        else:
            raise AssertionError(f"a pool survived its stack's delete: {left!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
