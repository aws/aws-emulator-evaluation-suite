"""deploy-cfn-lakeformation-permissions-resource-replacement-on-missing-database-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-lakeformation-permissions-resource-replacement-on-missing-database-rejected"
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

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
# Lake Formation's own refusal as CloudFormation embeds it: message, status code and error code.
_SERVICE_ERROR = re.compile(
    r"(?P<message>[^\"]+?) \(Service: [^;()]+; Status Code: (?P<status>\d+); "
    r"Error Code: (?P<code>[A-Za-z]+);")


def _doc(role, live, granted_on):
    """A role, the databases in ``live``, and a DESCRIBE grant on database name ``granted_on``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Steward": {"Type": "AWS::IAM::Role", "Properties": {
                "RoleName": role, "AssumeRolePolicyDocument": _ASSUME}},
            "Catalogued": {"Type": "AWS::Glue::Database", "Properties": {
                "CatalogId": {"Ref": "AWS::AccountId"}, "DatabaseInput": {"Name": live[0]}}},
            "Spare": {"Type": "AWS::Glue::Database", "Properties": {
                "CatalogId": {"Ref": "AWS::AccountId"}, "DatabaseInput": {"Name": live[1]}}},
            "Entitlement": {"Type": "AWS::LakeFormation::Permissions",
                            "DependsOn": ["Steward", "Catalogued", "Spare"], "Properties": {
                                "DataLakePrincipal": {"DataLakePrincipalIdentifier": {
                                    "Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/"
                                               + role}},
                                "Resource": {"DatabaseResource": {"Name": granted_on}},
                                "Permissions": ["DESCRIBE"],
                            }},
        },
        "Outputs": {"StewardArn": {"Value": {"Fn::GetAtt": ["Steward", "Arn"]}},
                    "EntitlementRef": {"Value": {"Ref": "Entitlement"}}},
    })


def _describe_on(lf, principal, db):
    """True when Lake Formation lists DESCRIBE for ``principal`` on database ``db``."""
    kw = {"Principal": {"DataLakePrincipalIdentifier": principal},
          "Resource": {"Database": {"Name": db}}}
    while True:
        page = lf.list_permissions(**kw)
        if any("DESCRIBE" in r["Permissions"] for r in page["PrincipalResourcePermissions"]):
            return True
        if not page.get("NextToken"):
            return False
        kw["NextToken"] = page["NextToken"]


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation LakeFormation Permissions replaced onto a missing database rolls back.

    Lake Formation refuses the grant with InvalidInputException; the original grant stays with its
    physical id, and the same update naming an existing database then succeeds.
    """
    cf = ctx.client("cloudformation")
    lf = ctx.client("lakeformation")
    stack = ctx.unique_name("sim2real-xsvc-lfperm-missingdb-")
    role = ctx.unique_name("sim2real-xsvc-lfperm-steward-")
    first = ctx.unique_name("sim2real_xsvc_lfperm_first_").lower().replace("-", "_")
    second = ctx.unique_name("sim2real_xsvc_lfperm_second_").lower().replace("-", "_")
    missing = ctx.unique_name("sim2real_xsvc_lfperm_absent_").lower().replace("-", "_")

    stack_id = create_stack(ctx, cf, stack, _doc(role, (first, second), first),
                            Capabilities=["CAPABILITY_NAMED_IAM"])
    assert re.fullmatch(
        rf"arn:[^:]+:cloudformation:{re.escape(ctx.region)}:{ctx.account}:stack/"
        rf"{re.escape(stack)}/[0-9a-f-]{{36}}", stack_id), f"CreateStack StackId {stack_id!r}"
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    steward, original = out["StewardArn"], out["EntitlementRef"]
    partition = stack_id.split(":")[1]
    assert steward == f"arn:{partition}:iam::{ctx.account}:role/{role}", (
        f"GetAtt Steward.Arn {steward!r} is not the named role"
    )
    until(lambda: _describe_on(lf, steward, first), bool)

    # The one break: the grant's Resource names a database nobody created.
    got = _refusal(lambda: lf.grant_permissions(
        Principal={"DataLakePrincipalIdentifier": steward},
        Resource={"Database": {"Name": missing}}, Permissions=["DESCRIBE"]))
    assert got == ("InvalidInputException", "Database not found."), (
        f"a direct grant on the missing database answered {got!r}"
    )
    cf.update_stack(StackName=stack_id, TemplateBody=_doc(role, (first, second), missing),
                    Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"update onto the missing database ended {status!r}"
    )
    events = stack_events(cf, stack_id)
    failed = [e for e in events
              if e["LogicalResourceId"] == "Entitlement" and e["ResourceStatus"] == "UPDATE_FAILED"]
    assert len(failed) == 1, f"Entitlement has {len(failed)} UPDATE_FAILED rows"
    reason = failed[0].get("ResourceStatusReason") or ""
    m = _SERVICE_ERROR.search(reason)
    surfaced = (m["code"], m["message"], m["status"]) if m else None
    assert surfaced == (got[0], got[1], "400"), (
        f"the failed replacement surfaces {surfaced!r}, not the direct refusal {got!r}: {reason!r}"
    )

    kept = stack_outputs(cf, stack_id)["EntitlementRef"]
    assert kept == original, "the rolled-back stack's Ref(Entitlement) changed"
    still = until(lambda: _describe_on(lf, steward, first), bool)
    assert still, "the original grant was lost by the rolled-back replacement"
    assert _describe_on(lf, steward, missing) is False, (
        "Lake Formation lists DESCRIBE on the database that was never created"
    )

    # Restore: the identical replacement naming a database that exists goes through.
    cf.update_stack(StackName=stack_id, TemplateBody=_doc(role, (first, second), second),
                    Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"update onto an existing database ended {status!r}: "
        f"{decisive_rows(stack_events(cf, stack_id), 'Entitlement')!r}"
    )
    moved = until(lambda: _describe_on(lf, steward, second), bool)
    assert moved, "the role does not hold DESCRIBE on the existing database after the update"
    dropped = until(lambda: _describe_on(lf, steward, first), lambda held: not held)
    assert not dropped, "the role still holds DESCRIBE on the first database after the move"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
