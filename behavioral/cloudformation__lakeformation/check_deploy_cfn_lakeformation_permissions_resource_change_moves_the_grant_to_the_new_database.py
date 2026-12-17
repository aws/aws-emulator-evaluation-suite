"""deploy-cfn-lakeformation-permissions-resource-change-moves-the-grant-to-the-new-database."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-cfn-lakeformation-permissions-resource-change-moves-the-grant-to-the-new-database"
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

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _stack_body(role, dbs, target):
    """One named role, two databases, and a DESCRIBE grant on database ``dbs[target]``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Reader": {"Type": "AWS::IAM::Role", "Properties": {
                "RoleName": role, "AssumeRolePolicyDocument": _TRUST}},
            "Origin": {"Type": "AWS::Glue::Database", "Properties": {
                "CatalogId": {"Ref": "AWS::AccountId"}, "DatabaseInput": {"Name": dbs["Origin"]}}},
            "Destination": {"Type": "AWS::Glue::Database", "Properties": {
                "CatalogId": {"Ref": "AWS::AccountId"},
                "DatabaseInput": {"Name": dbs["Destination"]}}},
            "Access": {"Type": "AWS::LakeFormation::Permissions",
                       "DependsOn": ["Reader", "Origin", "Destination"], "Properties": {
                           "DataLakePrincipal": {"DataLakePrincipalIdentifier": {
                               "Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/"
                                          + role}},
                           "Resource": {"DatabaseResource": {"Name": dbs[target]}},
                           "Permissions": ["DESCRIBE"],
                       }},
        },
        "Outputs": {
            "ReaderArn": {"Value": {"Fn::GetAtt": ["Reader", "Arn"]}},
            "AccessRef": {"Value": {"Ref": "Access"}},
        },
    })


def _perms_on(lf, principal, db):
    """Sorted permissions Lake Formation lists for ``principal`` on database ``db``, all pages."""
    kw = {"Principal": {"DataLakePrincipalIdentifier": principal},
          "Resource": {"Database": {"Name": db}}}
    perms = set()
    while True:
        page = lf.list_permissions(**kw)
        for row in page["PrincipalResourcePermissions"]:
            perms.update(row["Permissions"])
        if not page.get("NextToken"):
            return sorted(perms)
        kw["NextToken"] = page["NextToken"]


def _principals_on(lf, db):
    """Principals holding any grant on database ``db``, read by resource alone, all pages."""
    kw = {"Resource": {"Database": {"Name": db}}}
    names = set()
    while True:
        page = lf.list_permissions(**kw)
        for row in page["PrincipalResourcePermissions"]:
            names.add(row["Principal"]["DataLakePrincipalIdentifier"])
        if not page.get("NextToken"):
            return names
        kw["NextToken"] = page["NextToken"]


def _await_change_set(cf, cs_id, timeout_s=120.0):
    """DescribeChangeSet every 2 s until it is CREATE_COMPLETE; FAILED or a timeout fails."""
    deadline = time.monotonic() + timeout_s
    while True:
        cs = cf.describe_change_set(ChangeSetName=cs_id)
        if cs["Status"] == "CREATE_COMPLETE":
            return cs
        assert cs["Status"] != "FAILED", f"change set FAILED: {cs.get('StatusReason')!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"change set {cs['Status']!r} after {timeout_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing Resource on a CloudFormation LakeFormation Permissions replaces the grant.

    The update mints a new physical id and deletes the old grant: the role then holds DESCRIBE
    on the second database and no longer on the first.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lakeformation-permissions.html
    """
    cf = ctx.client("cloudformation")
    lf = ctx.client("lakeformation")
    stack = ctx.unique_name("sim2real-xsvc-lfperm-resource-")
    role = ctx.unique_name("sim2real-xsvc-lfperm-reader-")
    dbs = {k: ctx.unique_name(f"sim2real_xsvc_lfperm_{k.lower()}_").lower().replace("-", "_")
           for k in ("Origin", "Destination")}

    stack_id = create_stack(ctx, cf, stack, _stack_body(role, dbs, "Origin"),
                            Capabilities=["CAPABILITY_NAMED_IAM"])
    assert re.fullmatch(
        rf"arn:[^:]+:cloudformation:{re.escape(ctx.region)}:{ctx.account}:stack/"
        rf"{re.escape(stack)}/[0-9a-f-]{{36}}", stack_id), f"CreateStack StackId {stack_id!r}"
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    reader = out["ReaderArn"]
    assert reader == f"arn:{partition}:iam::{ctx.account}:role/{role}", (
        f"GetAtt Reader.Arn {reader!r} is not the role the template names"
    )
    arns = {k: f"arn:{partition}:glue:{ctx.region}:{ctx.account}:database/{v}"
            for k, v in dbs.items()}
    before_ref = out["AccessRef"]
    assert before_ref == f"LakeFormation-{reader}::{arns['Origin']}", (
        f"Ref(Access) {before_ref!r} does not name the role and the first database"
    )
    until(lambda: _perms_on(lf, reader, dbs["Origin"]), lambda p: "DESCRIBE" in p)
    pre = _perms_on(lf, reader, dbs["Destination"])
    assert "DESCRIBE" not in pre, f"the role holds {pre!r} on the second database before the move"

    resp = cf.create_change_set(
        StackName=stack_id, ChangeSetName="sim2real-move-resource", ChangeSetType="UPDATE",
        TemplateBody=_stack_body(role, dbs, "Destination"), Capabilities=["CAPABILITY_NAMED_IAM"],
    )
    assert re.fullmatch(
        rf"arn:[^:]+:cloudformation:{re.escape(ctx.region)}:{ctx.account}:changeSet/"
        rf"sim2real-move-resource/[0-9a-f-]{{36}}", resp["Id"]), (
        f"CreateChangeSet Id {resp['Id']!r}"
    )
    cs = _await_change_set(cf, resp["Id"])
    # The plan's target is graded; the old physical id's delete row grades the replacement.
    planned = [(c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"],
                sorted(d["Target"].get("Name") for d in c["ResourceChange"]["Details"]))
               for c in cs["Changes"]]
    assert planned == [("Access", "Modify", ["Resource"])], f"change set plans {planned!r}"

    cf.execute_change_set(ChangeSetName=resp["Id"])
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id), 'Access')!r}"
    )
    after_ref = stack_outputs(cf, stack_id)["AccessRef"]
    assert after_ref == f"LakeFormation-{reader}::{arns['Destination']}", (
        f"Ref(Access) after the update {after_ref!r} does not name the second database"
    )
    rows = [(e["ResourceStatus"], e.get("PhysicalResourceId") == before_ref)
            for e in stack_events(cf, stack_id)
            if e["LogicalResourceId"] == "Access" and e["ResourceStatus"] == "DELETE_COMPLETE"]
    assert rows == [("DELETE_COMPLETE", True)], (
        f"delete rows of Access (status, is the first physical id): {rows!r}"
    )

    gained = until(lambda: _perms_on(lf, reader, dbs["Destination"]), lambda p: "DESCRIBE" in p)
    lost = until(lambda: _perms_on(lf, reader, dbs["Origin"]), lambda p: "DESCRIBE" not in p)
    assert "DESCRIBE" in gained and "DESCRIBE" not in lost, (
        f"after the move the role holds {gained!r} on the second database and {lost!r} on the first"
    )

    delete_stack(cf, stack_id)
    # The role is deleted with the stack, so grants are read by database rather than by principal.
    for key, db in dbs.items():
        holders = until(lambda db=db: _principals_on(lf, db), lambda n: reader not in n)
        assert reader not in holders, f"the deleted role still holds a grant on the {key} database"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
