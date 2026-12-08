"""deploy-ssmquicksetup-lifecycle-automation-runs-document-on-create-and-update-then-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-ssmquicksetup-lifecycle-automation-runs-document-on-create-and-update-then-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "ssm", "ssm-quicksetup"]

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

    Grade the error afterwards with expect_association_gone; a success past the deadline fails.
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


def expect_association_gone(ssm, association_id):
    """DescribeAssociation of a deleted id raises AssociationDoesNotExist.

    The message is graded by its fixed text around the id, which differs on every run.
    """
    try:
        found = ssm.describe_association(AssociationId=association_id)
    except ClientError as exc:
        code = exc.response["Error"].get("Code")
        message = exc.response["Error"].get("Message") or ""
        assert code == "AssociationDoesNotExist", f"deleted association answered {code!r}"
        assert message.startswith("Association ") and message.endswith(" does not exist."), (
            f"deleted association message {message!r}"
        )
        return
    raise AssertionError(f"a deleted association still describes: {found!r}")


# ---- Check-specific: the template, then run(). ----

_ASSOCIATION_PREFIX = "AWS-QuickSetup-LifecycleAutomation-"


def _runbook():
    """An Automation runbook writing "<ExecutionMode>:<Marker>" into the String parameter it names."""
    return {
        "schemaVersion": "0.3",
        "description": "Records the lifecycle event and marker in the named parameter.",
        "assumeRole": "{{ AutomationAssumeRole }}",
        "parameters": {
            "AutomationAssumeRole": {"type": "String"},
            "ParameterName": {"type": "String"},
            "Marker": {"type": "String"},
            "ExecutionMode": {"type": "String"},
        },
        "mainSteps": [{
            "name": "RecordEvent",
            "action": "aws:executeAwsApi",
            "inputs": {
                "Service": "ssm", "Api": "PutParameter", "Name": "{{ ParameterName }}",
                "Value": "{{ ExecutionMode }}:{{ Marker }}", "Type": "String", "Overwrite": True,
            },
        }],
    }


def _template(runbook_name, parameter_name, marker, resource_key, stack_name):
    parameter_arn = {"Fn::Sub": (
        "arn:${AWS::Partition}:ssm:${AWS::Region}:${AWS::AccountId}:parameter/" + parameter_name
    )}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "RunbookRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "ssm.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]},
                "Policies": [{"PolicyName": "record-event", "PolicyDocument": {
                    "Version": "2012-10-17", "Statement": [{
                        "Effect": "Allow", "Action": "ssm:PutParameter",
                        "Resource": parameter_arn}]}}],
            }},
            "Runbook": {"Type": "AWS::SSM::Document", "Properties": {
                "Name": runbook_name, "DocumentType": "Automation", "DocumentFormat": "JSON",
                "Content": _runbook(),
            }},
            "Lifecycle": {"Type": "AWS::SSMQuickSetup::LifecycleAutomation", "Properties": {
                "AutomationDocument": {"Ref": "Runbook"},
                "ResourceKey": resource_key,
                "AutomationParameters": {
                    "AutomationAssumeRole": [{"Fn::GetAtt": ["RunbookRole", "Arn"]}],
                    "ParameterName": [parameter_name],
                    "Marker": [marker],
                },
                "Tags": {"sim2real-lifecycle": stack_name},
            }},
        },
        "Outputs": {
            "LifecycleRef": {"Value": {"Ref": "Lifecycle"}},
            "LifecycleAssociationId": {"Value": {"Fn::GetAtt": ["Lifecycle", "AssociationId"]}},
            "RoleArn": {"Value": {"Fn::GetAtt": ["RunbookRole", "Arn"]}},
        },
    })


def _parameter_value(ssm, name):
    """The parameter's value, or None while it does not exist."""
    try:
        return ssm.get_parameter(Name=name)["Parameter"]["Value"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ParameterNotFound":
            return None
        raise


def _delete_parameter(ssm, name):
    try:
        ssm.delete_parameter(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise


def _associations_for(ssm, runbook_name):
    """Every association of document ``runbook_name``, from the paginated account-wide list."""
    rows = paginate(ssm, "list_associations", "Associations",
                    AssociationFilterList=[{"key": "Name", "value": runbook_name}])
    return [(r["AssociationId"], r.get("AssociationName")) for r in rows
            if r.get("Name") == runbook_name]


def _association(ssm, association_id):
    return ssm.describe_association(AssociationId=association_id)["AssociationDescription"]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's LifecycleAutomation is an SSM association running its runbook per lifecycle event.

    The association holds the template's document, parameters and tags under the Ref; create,
    update and delete each run the runbook with ExecutionMode Create, Update and Delete.
    """
    cf = ctx.client("cloudformation")
    ssm = ctx.client("ssm")
    stack = ctx.unique_name("sim2real-qslca-")
    runbook = ctx.unique_name("sim2real-qslca-doc-")
    parameter = ctx.unique_name("sim2real-qslca-marker-")
    first, second = f"{stack}-first", f"{stack}-second"

    # The runbook writes this parameter outside the stack; registered first, so it runs last.
    ctx.on_cleanup(lambda: _delete_parameter(ssm, parameter))
    stack_id = create_stack(ctx, cf, stack, _template(runbook, parameter, first, stack, stack),
                            Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    ref = out["LifecycleRef"]
    physical = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Lifecycle")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert (out["LifecycleAssociationId"], physical) == (ref, ref), (
        f"GetAtt AssociationId {out['LifecycleAssociationId']!r} and physical id {physical!r} "
        f"differ from Ref {ref!r}"
    )

    # Ref against an independent read: the account's associations of this runbook.
    listed = until(lambda: _associations_for(ssm, runbook), bool)
    want_listed = [(ref, _ASSOCIATION_PREFIX + stack)]
    assert listed == want_listed, f"associations of the runbook {listed!r}, expected {want_listed!r}"

    created = _association(ssm, ref)
    got = (created["Name"], created["Parameters"])
    want = (runbook, {
        "AutomationAssumeRole": [out["RoleArn"]], "ExecutionMode": ["Create"],
        "Marker": [first], "ParameterName": [parameter],
    })
    assert got == want, f"association (document, parameters) {got!r}, expected {want!r}"
    tag_rows = ssm.list_tags_for_resource(ResourceType="Association", ResourceId=ref)["TagList"]
    own_tags = {t["Key"]: t["Value"] for t in tag_rows if not t["Key"].startswith("aws:")}
    assert own_tags == {"sim2real-lifecycle": stack, "sim2real": stack}, (
        f"association tags {tag_rows!r}"
    )

    # The create ran the runbook as the role, with the event and the template's marker.
    value = until(lambda: _parameter_value(ssm, parameter), lambda v: v == f"Create:{first}")
    assert value == f"Create:{first}", f"after create the parameter reads {value!r}"

    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(runbook, parameter, second, stack, stack),
                    Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"marker update ended {status!r}"
    updated = _association(ssm, ref)
    got = (updated["Parameters"]["ExecutionMode"], updated["Parameters"]["Marker"],
           int(updated["AssociationVersion"]) - int(created["AssociationVersion"]))
    assert got == (["Update"], [second], 1), (
        f"after the update the same association has (mode, marker, version step) {got!r}"
    )
    value = until(lambda: _parameter_value(ssm, parameter), lambda v: v == f"Update:{second}")
    assert value == f"Update:{second}", f"after update the parameter reads {value!r}"

    delete_stack(cf, stack_id)
    value = until(lambda: _parameter_value(ssm, parameter), lambda v: v == f"Delete:{second}")
    assert value == f"Delete:{second}", f"after stack delete the parameter reads {value!r}"
    until_raises(lambda: _association(ssm, ref))
    expect_association_gone(ssm, ref)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
