"""deploy-cfn-lakeformation-permissions-list-change-updates-the-grant-in-place."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-cfn-lakeformation-permissions-list-change-updates-the-grant-in-place"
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

_ROLE_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _grant_template(role, db, permissions):
    """A named role, a database, and a grant of ``permissions`` on it to the role."""
    arn = {"Fn::Sub": f"arn:${{AWS::Partition}}:iam::${{AWS::AccountId}}:role/{role}"}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Analyst": {"Type": "AWS::IAM::Role", "Properties": {
                "RoleName": role, "AssumeRolePolicyDocument": _ROLE_TRUST}},
            "Warehouse": {"Type": "AWS::Glue::Database", "Properties": {
                "CatalogId": {"Ref": "AWS::AccountId"}, "DatabaseInput": {"Name": db}}},
            "Rights": {"Type": "AWS::LakeFormation::Permissions",
                       "DependsOn": ["Analyst", "Warehouse"], "Properties": {
                           "DataLakePrincipal": {"DataLakePrincipalIdentifier": arn},
                           "Resource": {"DatabaseResource": {"Name": db}},
                           "Permissions": permissions,
                       }},
        },
        "Outputs": {"AnalystArn": {"Value": {"Fn::GetAtt": ["Analyst", "Arn"]}},
                    "RightsRef": {"Value": {"Ref": "Rights"}}},
    })


def _listed(lf, principal, db):
    """Every permission ListPermissions reports for ``principal`` on database ``db``, all pages."""
    kw = {"Principal": {"DataLakePrincipalIdentifier": principal},
          "Resource": {"Database": {"Name": db}}}
    seen = set()
    while True:
        page = lf.list_permissions(**kw)
        for entry in page["PrincipalResourcePermissions"]:
            seen.update(entry["Permissions"])
        if not page.get("NextToken"):
            return seen
        kw["NextToken"] = page["NextToken"]


def _change_set_ready(cf, cs_id, timeout_s=120.0):
    """Wait for DescribeChangeSet to report CREATE_COMPLETE, failing on FAILED or the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        cs = cf.describe_change_set(ChangeSetName=cs_id)
        if cs["Status"] == "CREATE_COMPLETE":
            return cs
        assert cs["Status"] != "FAILED", f"change set FAILED with {cs.get('StatusReason')!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r} at {timeout_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing only Permissions on a CloudFormation LakeFormation Permissions updates it in place.

    No delete runs for the grant and its physical id survives, while Lake Formation lists the added
    permission beside the kept one for the same principal and database.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lakeformation-permissions.html
    """
    cf = ctx.client("cloudformation")
    lf = ctx.client("lakeformation")
    stack = ctx.unique_name("sim2real-xsvc-lfperm-inplace-")
    role = ctx.unique_name("sim2real-xsvc-lfperm-analyst-")
    db = ctx.unique_name("sim2real_xsvc_lfperm_inplace_").lower().replace("-", "_")

    stack_id = create_stack(ctx, cf, stack, _grant_template(role, db, ["DESCRIBE"]),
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
    analyst, ref = out["AnalystArn"], out["RightsRef"]
    assert analyst == f"arn:{partition}:iam::{ctx.account}:role/{role}", (
        f"GetAtt Analyst.Arn {analyst!r} is not the named role"
    )
    db_arn = f"arn:{partition}:glue:{ctx.region}:{ctx.account}:database/{db}"
    assert ref == f"LakeFormation-{analyst}::{db_arn}", (
        "Ref(Rights) does not name the role and the database"
    )
    first = until(lambda: _listed(lf, analyst, db), lambda p: "DESCRIBE" in p)
    assert "ALTER" not in first, f"ALTER is listed before it was granted: {sorted(first)!r}"

    resp = cf.create_change_set(
        StackName=stack_id, ChangeSetName="sim2real-widen", ChangeSetType="UPDATE",
        TemplateBody=_grant_template(role, db, ["ALTER", "DESCRIBE"]),
        Capabilities=["CAPABILITY_NAMED_IAM"],
    )
    assert re.fullmatch(
        rf"arn:[^:]+:cloudformation:{re.escape(ctx.region)}:{ctx.account}:changeSet/"
        rf"sim2real-widen/[0-9a-f-]{{36}}", resp["Id"]), f"CreateChangeSet Id {resp['Id']!r}"
    cs = _change_set_ready(cf, resp["Id"])
    # Only the planned target is graded; the executed update's events decide in place or not.
    plan = [(c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"],
             sorted(d["Target"].get("Name") for d in c["ResourceChange"]["Details"]))
            for c in cs["Changes"]]
    assert plan == [("Rights", "Modify", ["Permissions"])], f"change set plans {plan!r}"
    cf.execute_change_set(ChangeSetName=resp["Id"])
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"widening update ended {status!r}"
    widened = until(lambda: _listed(lf, analyst, db), lambda p: {"ALTER", "DESCRIBE"} <= p)
    assert {"ALTER", "DESCRIBE"} <= widened, f"after widening the role holds {sorted(widened)!r}"

    same = stack_outputs(cf, stack_id)["RightsRef"]
    assert same == ref, "Ref(Rights) changed across the in-place update"
    deletes = [e["ResourceStatus"] for e in stack_events(cf, stack_id)
               if e["LogicalResourceId"] == "Rights" and e["ResourceStatus"].startswith("DELETE")]
    assert deletes == [], f"an in-place update deleted the grant: {deletes!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
