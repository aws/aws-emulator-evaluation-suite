"""deploy-cfn-emrserverless-application-invalid-type-update-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-cfn-emrserverless-application-invalid-type-update-rejected"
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
            "Pool": {
                "Type": "AWS::EMRServerless::Application",
                "Properties": {
                    "Name": app_name,
                    "ReleaseLabel": _LABEL,
                    "Type": engine,
                    "AutoStartConfiguration": {"Enabled": False},
                },
            },
        },
        "Outputs": {"PoolRef": {"Value": {"Ref": "Pool"}}},
    })


def _listed_under(emrs, app_name: str) -> list[str]:
    """Ids the default ListApplications answer holds under ``app_name``, every page read."""
    return sorted(a["id"] for a in paginate(emrs, "list_applications", "applications")
                  if a["name"] == app_name)


@tags("axis:rejection", "cap:c4", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack update that replaces an AWS::EMRServerless::Application with an unsupported Type fails
    and rolls back, leaving the original Spark application in place, CREATED and still listed; the
    same update with the supported Type HIVE then completes.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-emrserverless-application.html
    """
    cf = ctx.client("cloudformation")
    emrs = ctx.client("emr-serverless")
    stack = ctx.unique_name("sim2real-xsvc-emrsbad-")
    app_name = ctx.unique_name("sim2real-xsvc-emrsbad-app-")
    left = ctx.time_left()
    wait_s = 300.0 if left is None else max(60.0, min(300.0, (left - 120.0) / 4))

    # Positive control: the same template with a supported Type deploys.
    stack_id = create_stack(ctx, cf, stack, _template(app_name, "SPARK"))
    status = wait_stack(cf, stack_id, timeout_s=wait_s)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    kept_id = stack_outputs(cf, stack_id)["PoolRef"]
    assert re.fullmatch(r"[0-9a-z]{1,64}", kept_id), f"Ref {kept_id!r} off the applicationId pattern"
    before = emrs.get_application(applicationId=kept_id)["application"]

    cf.update_stack(StackName=stack_id, TemplateBody=_template(app_name, "SPARKLE"))
    status = wait_stack(cf, stack_id, timeout_s=wait_s)
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"update with an unsupported Type ended {status!r}: "
        f"{decisive_rows(stack_events(cf, stack_id), 'Pool')!r}"
    )
    rows = decisive_rows(stack_events(cf, stack_id), "Pool")
    # Create, the refused replacement, the rollback's update back to the original, then the
    # rollback cleanup removing the replacement that never came up.
    want_rows = [("Pool", "CREATE_COMPLETE"), ("Pool", "UPDATE_FAILED"), ("Pool", "UPDATE_COMPLETE"),
                 ("Pool", "DELETE_COMPLETE")]
    assert rows == want_rows, f"the application's decisive rows are {rows!r}, expected {want_rows!r}"

    assert stack_outputs(cf, stack_id)["PoolRef"] == kept_id, "rollback changed the Ref"
    after = emrs.get_application(applicationId=kept_id)["application"]
    got = (after["name"], after["type"], after["state"], after["releaseLabel"], after["createdAt"])
    want = (app_name, "Spark", "CREATED", _LABEL, before["createdAt"])
    assert got == want, f"the original application after rollback reads {got!r}, expected {want!r}"
    listed = until(lambda: _listed_under(emrs, app_name), lambda ids: kept_id in ids, wait_s)
    assert listed == [kept_id], f"ListApplications under the name reports {listed!r}"

    # Legal neighbour: the identical update with a supported Type replaces the application.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(app_name, "HIVE"))
    status = wait_stack(cf, stack_id, timeout_s=wait_s)
    assert status == "UPDATE_COMPLETE", (
        f"update with Type HIVE ended {status!r}: "
        f"{decisive_rows(stack_events(cf, stack_id), 'Pool')!r}"
    )
    hive_id = stack_outputs(cf, stack_id)["PoolRef"]
    assert re.fullmatch(r"[0-9a-z]{1,64}", hive_id), f"Ref {hive_id!r} off the applicationId pattern"
    assert hive_id != kept_id, "the supported Type update kept the original application id"
    hive = emrs.get_application(applicationId=hive_id)["application"]
    got = (hive["name"], hive["type"], hive["state"])
    assert got == (app_name, "Hive", "CREATED"), f"the replacement application reads {got!r}"

    delete_stack(cf, stack_id)
    for app_id in (kept_id, hive_id):
        final = until(lambda a=app_id: emrs.get_application(applicationId=a)["application"]["state"],
                      lambda s: s == "TERMINATED", wait_s)
        assert final == "TERMINATED", f"an application after stack delete reads {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
