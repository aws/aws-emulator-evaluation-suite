"""deploy-cfn-emrserverless-application-name-change-replaces-application."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-cfn-emrserverless-application-name-change-replaces-application"
GROUP = "deploy"
SERVICES = ["cloudformation", "emr-serverless"]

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

_LABEL = "emr-7.9.0"


def _template(app_name: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Engine": {
                "Type": "AWS::EMRServerless::Application",
                "Properties": {
                    "Name": app_name,
                    "ReleaseLabel": _LABEL,
                    "Type": "SPARK",
                    "AutoStartConfiguration": {"Enabled": False},
                },
            },
        },
        "Outputs": {
            "EngineRef": {"Value": {"Ref": "Engine"}},
            "EngineId": {"Value": {"Fn::GetAtt": ["Engine", "ApplicationId"]}},
            "EngineArn": {"Value": {"Fn::GetAtt": ["Engine", "Arn"]}},
        },
    })


def _planned_update(cf, stack_id: str, template: str, budget_s: float) -> dict:
    """Create an UPDATE change set for ``template`` and return it once CREATE_COMPLETE."""
    cs_id = cf.create_change_set(
        StackName=stack_id, ChangeSetName="sim2real-rename", ChangeSetType="UPDATE",
        TemplateBody=template,
    )["Id"]
    change_set = until(lambda: cf.describe_change_set(ChangeSetName=cs_id),
                       lambda c: c["Status"] in ("CREATE_COMPLETE", "FAILED"), budget_s)
    assert change_set["Status"] == "CREATE_COMPLETE", (
        f"change set ended {change_set['Status']!r}"
    )
    return change_set


def _state(emrs, app_id: str) -> str:
    return emrs.get_application(applicationId=app_id)["application"]["state"]


def _ids_named(emrs, app_name: str) -> list[str]:
    """Ids the default ListApplications answer reports under ``app_name``, every page read."""
    return sorted(a["id"] for a in paginate(emrs, "list_applications", "applications")
                  if a["name"] == app_name)


@tags("axis:happy-path", "cap:c4", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Renaming an AWS::EMRServerless::Application in a stack update is planned as a replacement:
    a new application carries the new name while the old one reads TERMINATED and leaves the list.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-emrserverless-application.html
    """
    cf = ctx.client("cloudformation")
    emrs = ctx.client("emr-serverless")
    stack = ctx.unique_name("sim2real-xsvc-emrsren-")
    first = ctx.unique_name("sim2real-xsvc-emrsren-a-")
    second = ctx.unique_name("sim2real-xsvc-emrsren-b-")
    left = ctx.time_left()
    wait_s = 300.0 if left is None else max(60.0, min(300.0, (left - 120.0) / 4))

    stack_id = create_stack(ctx, cf, stack, _template(first))
    status = wait_stack(cf, stack_id, timeout_s=wait_s)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    old_id = out["EngineRef"]
    assert re.fullmatch(r"[0-9a-z]{1,64}", old_id), f"Ref {old_id!r} off the applicationId pattern"
    assert out["EngineId"] == old_id, f"GetAtt ApplicationId {out['EngineId']!r} != Ref {old_id!r}"
    listed = until(lambda: _ids_named(emrs, first), lambda ids: old_id in ids, wait_s)
    assert listed == [old_id], f"ListApplications under the first name reports {listed!r}"

    change_set = _planned_update(cf, stack_id, _template(second), wait_s)
    plan = [(c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"],
             c["ResourceChange"]["Replacement"]) for c in change_set["Changes"]]
    assert plan == [("Engine", "Modify", "True")], f"change set plans {plan!r}"
    targets = {(d["Target"]["Attribute"], d["Target"].get("Name"), d["Target"]["RequiresRecreation"])
               for d in change_set["Changes"][0]["ResourceChange"]["Details"]}
    assert targets == {("Properties", "Name", "Always")}, f"change set details {targets!r}"

    cf.execute_change_set(ChangeSetName=change_set["ChangeSetId"])
    status = wait_stack(cf, stack_id, timeout_s=wait_s)
    assert status == "UPDATE_COMPLETE", (
        f"rename update ended {status!r}: {decisive_rows(stack_events(cf, stack_id), 'Engine')!r}"
    )
    out = stack_outputs(cf, stack_id)
    new_id = out["EngineRef"]
    assert re.fullmatch(r"[0-9a-z]{1,64}", new_id), f"Ref {new_id!r} off the applicationId pattern"
    assert new_id != old_id, "the rename kept the same application id instead of replacing it"
    assert out["EngineId"] == new_id, f"GetAtt ApplicationId {out['EngineId']!r} != Ref {new_id!r}"

    app = emrs.get_application(applicationId=new_id)["application"]
    got = (app["name"], app["state"], app["releaseLabel"], app["arn"])
    assert got == (second, "CREATED", _LABEL, out["EngineArn"]), f"replacement reads {got!r}"
    listed = until(lambda: _ids_named(emrs, second), lambda ids: new_id in ids, wait_s)
    assert listed == [new_id], f"ListApplications under the new name reports {listed!r}"

    old_state = until(lambda: _state(emrs, old_id), lambda s: s == "TERMINATED", wait_s)
    assert old_state == "TERMINATED", f"replaced application reads {old_state!r}"
    gone = until(lambda: _ids_named(emrs, first), lambda ids: old_id not in ids, wait_s)
    assert gone == [], f"the replaced application is still listed under its name: {gone!r}"

    delete_stack(cf, stack_id)
    final = until(lambda: _state(emrs, new_id), lambda s: s == "TERMINATED", wait_s)
    assert final == "TERMINATED", f"application after stack delete reads {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
