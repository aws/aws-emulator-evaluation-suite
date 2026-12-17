"""deploy-cfn-emrserverless-application-type-change-replaces-application."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-cfn-emrserverless-application-type-change-replaces-application"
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


def _template(app_name: str, engine: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Runtime": {
                "Type": "AWS::EMRServerless::Application",
                "Properties": {
                    "Name": app_name,
                    "ReleaseLabel": _LABEL,
                    "Type": engine,
                    "AutoStartConfiguration": {"Enabled": False},
                },
            },
        },
        "Outputs": {
            "RuntimeRef": {"Value": {"Ref": "Runtime"}},
            "RuntimeArn": {"Value": {"Fn::GetAtt": ["Runtime", "Arn"]}},
        },
    })


def _change_set(cf, stack_id: str, template: str, budget_s: float) -> dict:
    """An UPDATE change set for ``template``, read once it reaches CREATE_COMPLETE."""
    cs_id = cf.create_change_set(
        StackName=stack_id, ChangeSetName="sim2real-engine", ChangeSetType="UPDATE",
        TemplateBody=template,
    )["Id"]
    described = until(lambda: cf.describe_change_set(ChangeSetName=cs_id),
                      lambda c: c["Status"] in ("CREATE_COMPLETE", "FAILED"), budget_s)
    assert described["Status"] == "CREATE_COMPLETE", f"change set ended {described['Status']!r}"
    return described


def _application(emrs, app_id: str) -> dict:
    return emrs.get_application(applicationId=app_id)["application"]


def _named(emrs, app_name: str) -> list[str]:
    """Ids the default ListApplications answer holds under ``app_name``, every page read."""
    return sorted(a["id"] for a in paginate(emrs, "list_applications", "applications")
                  if a["name"] == app_name)


@tags("axis:happy-path", "cap:c4", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing an AWS::EMRServerless::Application's Type from SPARK to HIVE is planned and run as a
    replacement: a new Hive application takes the same name and the Spark one reads TERMINATED.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-emrserverless-application.html
    """
    cf = ctx.client("cloudformation")
    emrs = ctx.client("emr-serverless")
    stack = ctx.unique_name("sim2real-xsvc-emrstyp-")
    app_name = ctx.unique_name("sim2real-xsvc-emrstyp-app-")
    left = ctx.time_left()
    wait_s = 300.0 if left is None else max(60.0, min(300.0, (left - 120.0) / 4))

    stack_id = create_stack(ctx, cf, stack, _template(app_name, "SPARK"))
    status = wait_stack(cf, stack_id, timeout_s=wait_s)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    spark_id = stack_outputs(cf, stack_id)["RuntimeRef"]
    assert re.fullmatch(r"[0-9a-z]{1,64}", spark_id), f"Ref {spark_id!r} off the applicationId pattern"
    spark = _application(emrs, spark_id)
    assert (spark["type"], spark["state"]) == ("Spark", "CREATED"), (
        f"first application reads {(spark['type'], spark['state'])!r}"
    )

    change_set = _change_set(cf, stack_id, _template(app_name, "HIVE"), wait_s)
    plan = [(c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"],
             c["ResourceChange"]["Replacement"]) for c in change_set["Changes"]]
    assert plan == [("Runtime", "Modify", "True")], f"change set plans {plan!r}"
    details = {(d["Target"]["Attribute"], d["Target"].get("Name"), d["Target"]["RequiresRecreation"])
               for d in change_set["Changes"][0]["ResourceChange"]["Details"]}
    assert details == {("Properties", "Type", "Always")}, f"change set details {details!r}"

    cf.execute_change_set(ChangeSetName=change_set["ChangeSetId"])
    status = wait_stack(cf, stack_id, timeout_s=wait_s)
    assert status == "UPDATE_COMPLETE", (
        f"engine update ended {status!r}: {decisive_rows(stack_events(cf, stack_id), 'Runtime')!r}"
    )
    out = stack_outputs(cf, stack_id)
    hive_id = out["RuntimeRef"]
    assert re.fullmatch(r"[0-9a-z]{1,64}", hive_id), f"Ref {hive_id!r} off the applicationId pattern"
    assert hive_id != spark_id, "the Type change kept the same application id"
    hive = _application(emrs, hive_id)
    got = (hive["name"], hive["type"], hive["state"], hive["releaseLabel"], hive["arn"])
    assert got == (app_name, "Hive", "CREATED", _LABEL, out["RuntimeArn"]), f"replacement reads {got!r}"

    old = until(lambda: _application(emrs, spark_id)["state"], lambda s: s == "TERMINATED", wait_s)
    assert old == "TERMINATED", f"the replaced Spark application reads {old!r}"
    listed = until(lambda: _named(emrs, app_name), lambda ids: ids == [hive_id], wait_s)
    assert listed == [hive_id], f"ListApplications under the shared name reports {listed!r}"

    delete_stack(cf, stack_id)
    final = until(lambda: _application(emrs, hive_id)["state"], lambda s: s == "TERMINATED", wait_s)
    assert final == "TERMINATED", f"the Hive application after stack delete reads {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
