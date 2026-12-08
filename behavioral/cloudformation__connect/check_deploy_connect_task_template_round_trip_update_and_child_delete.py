"""deploy-connect-task-template-round-trip-update-and-child-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-connect-task-template-round-trip-update-and-child-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "connect"]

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


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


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


# ---- Check-specific: the template, then run(). ----

_FLOW_CONTENT = {
    "Version": "2019-10-30",
    "StartAction": "hangup",
    "Actions": [{"Identifier": "hangup", "Type": "DisconnectParticipant",
                 "Parameters": {}, "Transitions": {}}],
}


def _task_fields():
    return [
        {"Id": {"Name": "Name"}, "Type": "NAME"},
        {"Id": {"Name": "Description"}, "Type": "DESCRIPTION"},
        {"Id": {"Name": "urgency"}, "Type": "SINGLE_SELECT",
         "SingleSelectOptions": ["routine", "urgent"]},
    ]


def _body(alias, template_name, description, status, with_template=True):
    """An instance and a disconnect flow, plus (optionally) a task template routed to the flow."""
    instance_arn = {"Fn::GetAtt": ["Instance", "Arn"]}
    resources = {
        "Instance": {"Type": "AWS::Connect::Instance", "Properties": {
            "IdentityManagementType": "CONNECT_MANAGED",
            "InstanceAlias": alias,
            "Attributes": {"InboundCalls": False, "OutboundCalls": False},
        }},
        "Flow": {"Type": "AWS::Connect::ContactFlow", "Properties": {
            "InstanceArn": instance_arn,
            "Name": f"{template_name}-flow",
            "Type": "CONTACT_FLOW",
            "Content": json.dumps(_FLOW_CONTENT),
        }},
    }
    outputs = {
        "InstanceId": {"Value": {"Fn::GetAtt": ["Instance", "Id"]}},
        "InstanceArn": {"Value": instance_arn},
        "FlowArn": {"Value": {"Fn::GetAtt": ["Flow", "ContactFlowArn"]}},
    }
    if with_template:
        resources["TaskTemplate"] = {"Type": "AWS::Connect::TaskTemplate", "Properties": {
            "InstanceArn": instance_arn,
            "Name": template_name,
            "Description": description,
            "Status": status,
            "ContactFlowArn": {"Fn::GetAtt": ["Flow", "ContactFlowArn"]},
            "Fields": _task_fields(),
            "Constraints": {
                "RequiredFields": [{"Id": {"Name": "Name"}}, {"Id": {"Name": "urgency"}}],
                "ReadOnlyFields": [{"Id": {"Name": "Description"}}],
            },
            "Defaults": [{"Id": {"Name": "urgency"}, "DefaultValue": "routine"}],
            "Tags": [{"Key": "sim2real-task-template", "Value": template_name}],
        }}
        outputs["TemplateRef"] = {"Value": {"Ref": "TaskTemplate"}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09",
                       "Resources": resources, "Outputs": outputs})


def _named(connect, instance_id, name):
    """Every ListTaskTemplates summary of the instance carrying ``name``, across all pages."""
    return [t for t in paginate(connect, "list_task_templates", "TaskTemplates",
                                InstanceId=instance_id) if t["Name"] == name]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation Connect task template reads back through Connect with every property.

    An in-place update keeps its id, dropping it from the stack removes it while the instance
    answers, and deleting the stack removes the instance.
    """
    cf = ctx.client("cloudformation")
    connect = ctx.client("connect")
    stack = ctx.unique_name("sim2real-cfntt-")
    alias = ctx.unique_name("sim2real-tt-")
    name = ctx.unique_name("sim2real-tt-tmpl-")

    stack_id = create_stack(ctx, cf, stack, _body(alias, name, "triage inbox", "ACTIVE"))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    instance_id = out["InstanceId"]
    flow_id = out["FlowArn"].rsplit("/", 1)[1]

    # Ref against the independent list by name, then the read handler by the listed id.
    listed = until(lambda: _named(connect, instance_id, name), bool)
    assert [t["Arn"] for t in listed] == [out["TemplateRef"]], (
        f"ListTaskTemplates found {listed!r} for Ref {out['TemplateRef']!r}"
    )
    template_id = listed[0]["Id"]
    want_arn = f"{out['InstanceArn']}/task-template/{template_id}"
    assert out["TemplateRef"] == want_arn, f"Ref {out['TemplateRef']!r}, expected {want_arn!r}"
    got = connect.get_task_template(InstanceId=instance_id, TaskTemplateId=template_id)
    seen = {k: got.get(k) for k in ("InstanceId", "Id", "Arn", "Name", "Description",
                                    "ContactFlowId", "Status", "Fields", "Constraints",
                                    "Defaults")}
    want = {
        "InstanceId": instance_id, "Id": template_id, "Arn": want_arn, "Name": name,
        "Description": "triage inbox", "ContactFlowId": flow_id, "Status": "ACTIVE",
        "Fields": _task_fields(),
        "Constraints": {
            "RequiredFields": [{"Id": {"Name": "Name"}}, {"Id": {"Name": "urgency"}}],
            "ReadOnlyFields": [{"Id": {"Name": "Description"}}],
        },
        "Defaults": {"DefaultFieldValues": [{"Id": {"Name": "urgency"},
                                             "DefaultValue": "routine"}]},
    }
    assert seen == want, f"GetTaskTemplate read {seen!r}, expected {want!r}"
    want_tags = {
        "sim2real-task-template": name,
        "sim2real": stack,
        "aws:cloudformation:stack-name": stack,
        "aws:cloudformation:stack-id": stack_id,
        "aws:cloudformation:logical-id": "TaskTemplate",
    }
    assert got.get("Tags") == want_tags, f"template tags {got.get('Tags')!r}"

    # Description and Status update in place: the same id answers with the new values.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_body(alias, name, "triage closed", "INACTIVE"))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_COMPLETE", f"in-place update ended {status!r}"
    assert stack_outputs(cf, stack_id)["TemplateRef"] == want_arn, "update replaced the template"
    after = until(
        lambda: connect.get_task_template(InstanceId=instance_id, TaskTemplateId=template_id),
        lambda r: r.get("Status") == "INACTIVE",
    )
    assert (after["Id"], after["Description"]) == (template_id, "triage closed"), (
        f"after the update the template reads id {after['Id']!r}, "
        f"description {after['Description']!r}"
    )

    # Dropping only the template removes it while its instance still answers.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_body(alias, name, "triage closed", "INACTIVE",
                                       with_template=False))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_COMPLETE", f"template-removing update ended {status!r}"
    gone = ("ResourceNotFoundException",
            "Failed to get task template: could not find template with given TaskTemplateId "
            f"{template_id}")
    until_raises(lambda: connect.get_task_template(InstanceId=instance_id,
                                                   TaskTemplateId=template_id))
    expect_error(lambda: connect.get_task_template(InstanceId=instance_id,
                                                   TaskTemplateId=template_id), *gone)
    remaining = until(lambda: _named(connect, instance_id, name), lambda r: r == [])
    assert remaining == [], f"the dropped template is still listed: {remaining!r}"
    instance = connect.describe_instance(InstanceId=instance_id)["Instance"]
    assert instance["InstanceStatus"] == "ACTIVE", f"instance reads {instance['InstanceStatus']!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: connect.describe_instance(InstanceId=instance_id))
    no_instance = ("ResourceNotFoundException", f"Instance {instance_id} not found")
    expect_error(lambda: connect.describe_instance(InstanceId=instance_id), *no_instance)
    expect_error(lambda: connect.get_task_template(InstanceId=instance_id,
                                                   TaskTemplateId=template_id), *gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
