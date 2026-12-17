"""deploy-launch-template-unknown-property-rejected-by-validation-unless-disabled."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-launch-template-unknown-property-rejected-by-validation-unless-disabled"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2"]

_LOGICAL = "Guard"
_TYPE = "AWS::EC2::LaunchTemplate"
_EXTRA = "Colour"

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack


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
    shape = (rf"arn:aws[a-z-]*:cloudformation:{ctx.region}:{ctx.account}:"
             rf"stack/{re.escape(name)}/[0-9a-f-]+")
    assert re.fullmatch(shape, created["StackId"]), "CreateStack returned another StackId shape"
    return created["StackId"]


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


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


# ---- check-specific part ----


def _template(name: str, **extra) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {_LOGICAL: {"Type": _TYPE, "Properties": {
            "LaunchTemplateName": name,
            "LaunchTemplateData": {"InstanceType": "t3.micro"},
            **extra,
        }}},
    })


def _templates_named(ec2, name: str) -> list[tuple]:
    """``(id, latest version)`` of each launch template EC2 lists under ``name``."""
    rows = paginate(ec2, "describe_launch_templates", "LaunchTemplates",
                    Filters=[{"Name": "launch-template-name", "Values": [name]}])
    return sorted((t["LaunchTemplateId"], t["LatestVersionNumber"]) for t in rows)


def _validation_rows(cf, stack_id: str) -> list[tuple]:
    """``(logical id, type, validation, status, mode, path)`` of each VALIDATION_ERROR event."""
    rows, kw = [], {"StackName": stack_id}
    while True:
        page = cf.describe_events(**kw)
        rows.extend((e.get("LogicalResourceId"), e.get("ResourceType"), e.get("ValidationName"),
                     e.get("ValidationStatus"), e.get("ValidationFailureMode"),
                     e.get("ValidationPath"))
                    for e in page["OperationEvents"] if e.get("EventType") == "VALIDATION_ERROR")
        if not page.get("NextToken"):
            return rows
        kw["NextToken"] = page["NextToken"]


def _resource_events(cf, stack_id: str) -> list[tuple]:
    """``(logical id, status, reason)`` of each resource event, never the stack's own, oldest first."""
    return [(e["LogicalResourceId"], e["ResourceStatus"], e.get("ResourceStatusReason"))
            for e in stack_events(cf, stack_id) if e.get("PhysicalResourceId") != stack_id]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStack's default validation refuses a launch template carrying an undeclared property
    before EC2 is asked; with DisableValidation the template is attempted and fails instead.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/validate-stack-deployments.html
    """
    ec2 = ctx.client("ec2")
    cf = ctx.client("cloudformation")
    base = ctx.unique_name("sim2real-xsvc-ltv-")

    # Positive control: the template without the undeclared property deploys and EC2 holds it.
    good = f"{base}-good"
    ok_id = create_stack(ctx, cf, good, _template(good))
    ok_status = wait_stack(cf, ok_id)
    assert ok_status == "CREATE_COMPLETE", f"the valid template's stack ended {ok_status!r}"
    physical = cf.describe_stack_resource(StackName=ok_id, LogicalResourceId=_LOGICAL)[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert physical.startswith("lt-"), f"the stack's template has physical id {physical!r}"
    listed = until(lambda: _templates_named(ec2, good), lambda rows: rows != [])
    assert listed == [(physical, 1)], f"EC2 lists {listed!r} under the stack's name"
    clean = _validation_rows(cf, ok_id)
    assert clean == [], f"a valid create reported validation errors {clean!r}"

    checked = f"{base}-chk"
    checked_id = create_stack(ctx, cf, checked, _template(checked, **{_EXTRA: "blue"}))
    checked_status = wait_stack(cf, checked_id)
    assert checked_status == "ROLLBACK_COMPLETE", f"the validated create ended {checked_status!r}"
    findings = _validation_rows(cf, checked_id)
    assert findings == [(_LOGICAL, _TYPE, "PROPERTY_VALIDATION", "FAILED", "FAIL",
                         f"/Resources/{_LOGICAL}/Properties/{_EXTRA}")], (
        f"the validated create's validation errors were {findings!r}"
    )
    attempted = [(lid, status) for lid, status, _ in _resource_events(cf, checked_id)]
    assert attempted == [], (
        f"validation failed yet a resource was attempted: its events were {attempted!r}"
    )

    unchecked = f"{base}-off"
    unchecked_id = create_stack(ctx, cf, unchecked, _template(unchecked, **{_EXTRA: "blue"}),
                                DisableValidation=True)
    unchecked_status = wait_stack(cf, unchecked_id)
    assert unchecked_status == "ROLLBACK_COMPLETE", (
        f"the unvalidated create ended {unchecked_status!r}"
    )
    events = _resource_events(cf, unchecked_id)
    statuses = [(lid, status) for lid, status, _ in events]
    assert statuses[:1] == [(_LOGICAL, "CREATE_IN_PROGRESS")], (
        f"with validation disabled the template should be attempted; events {statuses!r}"
    )
    failed = [reason for lid, status, reason in events
              if (lid, status) == (_LOGICAL, "CREATE_FAILED")]
    assert len(failed) == 1 and _EXTRA in (failed[0] or ""), (
        f"the attempted template should fail on the undeclared {_EXTRA!r}; events {statuses!r}"
    )
    skipped = _validation_rows(cf, unchecked_id)
    assert skipped == [], f"validation ran although disabled: {skipped!r}"

    for name in (checked, unchecked):
        held = _templates_named(ec2, name)
        assert held == [], f"EC2 lists {held!r} from a stack that rolled back"

    delete_stack(cf, ok_id)
    gone = until(lambda: _templates_named(ec2, good), lambda rows: rows == [])
    assert gone == [], f"the deleted stack's template still lists: {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
