"""deploy-identity-source-policy-store-change-replaces-the-identity-source."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-identity-source-policy-store-change-replaces-the-identity-source"
GROUP = "deploy"
SERVICES = ["cloudformation", "verifiedpermissions"]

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


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- The template, then run(). ----

_STORE_GONE = ("ResourceNotFoundException", "Resource not found")


def _template(stem, store_logical, entity_type):
    """A user pool with one app client, two policy stores and one identity source in one of them."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Pool": {"Type": "AWS::Cognito::UserPool", "Properties": {
                "UserPoolName": stem, "UserPoolTags": {"sim2real": stem}}},
            "AppClient": {"Type": "AWS::Cognito::UserPoolClient", "Properties": {
                "UserPoolId": {"Ref": "Pool"}, "ClientName": f"{stem}-app"}},
            "StoreA": {"Type": "AWS::VerifiedPermissions::PolicyStore", "Properties": {
                "ValidationSettings": {"Mode": "OFF"}, "Description": f"{stem} first"}},
            "StoreB": {"Type": "AWS::VerifiedPermissions::PolicyStore", "Properties": {
                "ValidationSettings": {"Mode": "OFF"}, "Description": f"{stem} second"}},
            "Source": {"Type": "AWS::VerifiedPermissions::IdentitySource", "Properties": {
                "PolicyStoreId": {"Ref": store_logical},
                "PrincipalEntityType": entity_type,
                "Configuration": {"CognitoUserPoolConfiguration": {
                    "UserPoolArn": {"Fn::GetAtt": ["Pool", "Arn"]},
                    "ClientIds": [{"Ref": "AppClient"}]}}}},
        },
        "Outputs": {
            "StoreA": {"Value": {"Ref": "StoreA"}},
            "StoreB": {"Value": {"Ref": "StoreB"}},
            "SourceId": {"Value": {"Fn::GetAtt": ["Source", "IdentitySourceId"]}},
            "ClientId": {"Value": {"Ref": "AppClient"}},
            "PoolArn": {"Value": {"Fn::GetAtt": ["Pool", "Arn"]}},
        },
    })


def _source_ids(avp, store_id):
    return sorted(s["identitySourceId"] for s in paginate(
        avp, "list_identity_sources", "identitySources", policyStoreId=store_id))


def _update(cf, stack_id, template):
    cf.update_stack(StackName=stack_id, TemplateBody=template)
    return wait_stack(cf, stack_id, timeout_s=600.0)


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A templated identity source keeps its id when PrincipalEntityType changes, and is replaced
    by a new identity source in the other policy store when PolicyStoreId changes, the old one
    deleted from the first store.
    """
    cf = ctx.client("cloudformation")
    avp = ctx.client("verifiedpermissions")
    stem = ctx.unique_name("sim2real-xsvc-avpis-")

    stack_id = create_stack(ctx, cf, stem, _template(stem, "StoreA", "Corp::User"))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    first = out["SourceId"]
    assert re.fullmatch(r"[a-zA-Z0-9-]{1,200}", first), f"IdentitySourceId {first!r}"
    assert out["StoreA"] != out["StoreB"], f"both stores read {out['StoreA']!r}"
    held = until(lambda: _source_ids(avp, out["StoreA"]), lambda ids: ids == [first])
    assert held == [first], f"first store lists {held!r}, expected only {first!r}"
    assert _source_ids(avp, out["StoreB"]) == [], "the second store lists an identity source"

    # An in-place property: the identity source keeps its id and reads the new entity type.
    status = _update(cf, stack_id, _template(stem, "StoreA", "Corp::Member"))
    assert status == "UPDATE_COMPLETE", f"entity-type update ended {status!r}"
    assert stack_outputs(cf, stack_id)["SourceId"] == first, "an in-place update replaced it"
    got = until(lambda: avp.get_identity_source(policyStoreId=out["StoreA"],
                                                identitySourceId=first),
                lambda r: r.get("principalEntityType") == "Corp::Member")
    assert got["principalEntityType"] == "Corp::Member", f"entity type {got!r}"

    # A create-only property: a new identity source in the second store, the first deleted.
    status = _update(cf, stack_id, _template(stem, "StoreB", "Corp::Member"))
    assert status == "UPDATE_COMPLETE", (
        f"store-moving update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    second = stack_outputs(cf, stack_id)["SourceId"]
    assert re.fullmatch(r"[a-zA-Z0-9-]{1,200}", second), f"IdentitySourceId {second!r}"
    assert second != first, f"moving the identity source kept its id {first!r}"
    moved = until(lambda: _source_ids(avp, out["StoreB"]), lambda ids: ids == [second])
    assert moved == [second], f"second store lists {moved!r}, expected only {second!r}"
    left = until(lambda: _source_ids(avp, out["StoreA"]), lambda ids: ids == [])
    assert left == [], f"first store still lists {left!r}"
    expect_error(lambda: avp.get_identity_source(policyStoreId=out["StoreA"],
                                                 identitySourceId=first),
                 "ResourceNotFoundException", "Resource Not Found.")
    new = avp.get_identity_source(policyStoreId=out["StoreB"], identitySourceId=second)
    cfg = new["configuration"]["cognitoUserPoolConfiguration"]
    seen = (new["principalEntityType"], cfg["userPoolArn"], cfg["clientIds"])
    want = ("Corp::Member", out["PoolArn"], [out["ClientId"]])
    assert seen == want, f"replacement reads {seen!r}, expected {want!r}"
    rows = [(e["ResourceStatus"], e.get("PhysicalResourceId"))
            for e in stack_events(cf, stack_id) if e["LogicalResourceId"] == "Source"
            and not e["ResourceStatus"].endswith("_IN_PROGRESS")]
    assert any(st == "DELETE_COMPLETE" and first in (pid or "") for st, pid in rows), (
        f"no DELETE_COMPLETE row for the replaced identity source: {rows!r}"
    )

    delete_stack(cf, stack_id)
    for store in (out["StoreA"], out["StoreB"]):
        expect_error(lambda s=store: avp.get_policy_store(policyStoreId=s), *_STORE_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
