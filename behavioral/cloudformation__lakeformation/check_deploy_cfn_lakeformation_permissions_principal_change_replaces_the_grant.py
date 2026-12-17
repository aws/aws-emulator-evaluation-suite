"""deploy-cfn-lakeformation-permissions-principal-change-replaces-the-grant."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-cfn-lakeformation-permissions-principal-change-replaces-the-grant"
GROUP = "deploy"
SERVICES = ["cloudformation", "lakeformation"]

# ---- CloudFormation helpers ----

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


# ---- Check-specific: the template, then run(). ----

_GLUE_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _template(db, roles, holder):
    """Two named roles, one database, and a DESCRIBE grant to the role named ``roles[holder]``."""
    principal = {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/" + roles[holder]}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "First": {"Type": "AWS::IAM::Role", "Properties": {
                "RoleName": roles["First"], "AssumeRolePolicyDocument": _GLUE_TRUST}},
            "Second": {"Type": "AWS::IAM::Role", "Properties": {
                "RoleName": roles["Second"], "AssumeRolePolicyDocument": _GLUE_TRUST}},
            "Db": {"Type": "AWS::Glue::Database", "Properties": {
                "CatalogId": {"Ref": "AWS::AccountId"}, "DatabaseInput": {"Name": db}}},
            "Grant": {"Type": "AWS::LakeFormation::Permissions",
                      "DependsOn": ["First", "Second", "Db"], "Properties": {
                          "DataLakePrincipal": {"DataLakePrincipalIdentifier": principal},
                          "Resource": {"DatabaseResource": {"Name": db}},
                          "Permissions": ["DESCRIBE"],
                      }},
        },
        "Outputs": {
            "FirstArn": {"Value": {"Fn::GetAtt": ["First", "Arn"]}},
            "SecondArn": {"Value": {"Fn::GetAtt": ["Second", "Arn"]}},
            "GrantRef": {"Value": {"Ref": "Grant"}},
        },
    })


def _held(lf, role_arn, db):
    """The union of every permission Lake Formation lists for ``role_arn`` on ``db``."""
    kw = {"Principal": {"DataLakePrincipalIdentifier": role_arn},
          "Resource": {"Database": {"Name": db}}}
    held = set()
    while True:
        page = lf.list_permissions(**kw)
        held.update(p for r in page["PrincipalResourcePermissions"] for p in r["Permissions"])
        if not page.get("NextToken"):
            return sorted(held)
        kw["NextToken"] = page["NextToken"]


def _grantees(lf, db):
    """Every principal Lake Formation lists a grant for on ``db``."""
    kw = {"Resource": {"Database": {"Name": db}}}
    found = set()
    while True:
        page = lf.list_permissions(**kw)
        found.update(r["Principal"]["DataLakePrincipalIdentifier"]
                     for r in page["PrincipalResourcePermissions"])
        if not page.get("NextToken"):
            return found
        kw["NextToken"] = page["NextToken"]


def _ready_change_set(cf, change_set_id, timeout_s=120.0):
    """Poll DescribeChangeSet until CREATE_COMPLETE; a FAILED change set fails with its reason."""
    deadline = time.monotonic() + timeout_s
    while True:
        cs = cf.describe_change_set(ChangeSetName=change_set_id)
        if cs["Status"] == "CREATE_COMPLETE":
            return cs
        assert cs["Status"] != "FAILED", f"change set failed: {cs.get('StatusReason')!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r} after {timeout_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing DataLakePrincipal on a CloudFormation LakeFormation Permissions replaces the grant.

    The change set plans a Modify of the grant's DataLakePrincipal; the update mints a new physical
    id, deletes the old grant, and Lake Formation lists DESCRIBE for the new principal only.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lakeformation-permissions.html
    """
    cf = ctx.client("cloudformation")
    lf = ctx.client("lakeformation")
    stack = ctx.unique_name("sim2real-xsvc-lfperm-principal-")
    db = ctx.unique_name("sim2real_xsvc_lfperm_principal_").lower().replace("-", "_")
    roles = {"First": ctx.unique_name("sim2real-xsvc-lfperm-first-"),
             "Second": ctx.unique_name("sim2real-xsvc-lfperm-second-")}

    stack_id = create_stack(ctx, cf, stack, _template(db, roles, "First"),
                            Capabilities=["CAPABILITY_NAMED_IAM"])
    assert re.fullmatch(
        rf"arn:[^:]+:cloudformation:{re.escape(ctx.region)}:{ctx.account}:stack/"
        rf"{re.escape(stack)}/[0-9a-f-]{{36}}", stack_id), f"CreateStack StackId {stack_id!r}"
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    first, second, old_ref = out["FirstArn"], out["SecondArn"], out["GrantRef"]
    partition = stack_id.split(":")[1]
    for logical, arn in (("First", first), ("Second", second)):
        want = f"arn:{partition}:iam::{ctx.account}:role/{roles[logical]}"
        assert arn == want, f"GetAtt {logical}.Arn {arn!r}, expected {want!r}"
    db_arn = f"arn:{partition}:glue:{ctx.region}:{ctx.account}:database/{db}"
    assert old_ref == f"LakeFormation-{first}::{db_arn}", (
        f"Ref(Grant) {old_ref!r} does not name the first role and the database"
    )
    held = until(lambda: _held(lf, first, db), lambda p: "DESCRIBE" in p)
    assert "DESCRIBE" not in _held(lf, second, db), "the second role holds DESCRIBE before the move"

    resp = cf.create_change_set(
        StackName=stack_id, ChangeSetName="sim2real-move-principal", ChangeSetType="UPDATE",
        TemplateBody=_template(db, roles, "Second"), Capabilities=["CAPABILITY_NAMED_IAM"],
    )
    assert re.fullmatch(
        rf"arn:[^:]+:cloudformation:{re.escape(ctx.region)}:{ctx.account}:changeSet/"
        rf"sim2real-move-principal/[0-9a-f-]{{36}}", resp["Id"]), (
        f"CreateChangeSet Id {resp['Id']!r}"
    )
    cs = _ready_change_set(cf, resp["Id"])
    # The plan's target is graded; the new physical id and the old one's delete grade replacement.
    changes = [c["ResourceChange"] for c in cs["Changes"]]
    summary = [(c["LogicalResourceId"], c["Action"]) for c in changes]
    assert summary == [("Grant", "Modify")], f"change set plans {summary!r}"
    targets = sorted({(d["Target"]["Attribute"], d["Target"].get("Name"))
                      for d in changes[0]["Details"]})
    assert targets == [("Properties", "DataLakePrincipal")], (
        f"change set details for Grant target {targets!r}"
    )

    cf.execute_change_set(ChangeSetName=resp["Id"])
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id), 'Grant')!r}"
    )
    new_ref = stack_outputs(cf, stack_id)["GrantRef"]
    assert new_ref == f"LakeFormation-{second}::{db_arn}", (
        f"Ref(Grant) after the update {new_ref!r} does not name the second role"
    )
    old_deleted = [e["ResourceStatus"] for e in stack_events(cf, stack_id)
                   if e["LogicalResourceId"] == "Grant" and e.get("PhysicalResourceId") == old_ref
                   and e["ResourceStatus"] == "DELETE_COMPLETE"]
    assert old_deleted == ["DELETE_COMPLETE"], (
        f"the replaced grant's physical id has delete rows {old_deleted!r}"
    )

    moved = until(lambda: _held(lf, second, db), lambda p: "DESCRIBE" in p)
    left = until(lambda: _held(lf, first, db), lambda p: "DESCRIBE" not in p)
    assert "DESCRIBE" in moved and "DESCRIBE" not in left, (
        f"after the move the second role holds {moved!r}, the first {left!r} (it held {held!r})"
    )

    delete_stack(cf, stack_id)
    final = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    assert final == "DELETE_COMPLETE", f"stack reads {final!r} after delete"
    # The roles are gone too, so the database's grants are read by resource, not by principal.
    after = until(lambda: _grantees(lf, db), lambda g: not g & {first, second})
    assert not after & {first, second}, f"a stack role still holds a grant on {db!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
