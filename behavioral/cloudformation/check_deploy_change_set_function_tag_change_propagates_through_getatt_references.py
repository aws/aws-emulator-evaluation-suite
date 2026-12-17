"""deploy-change-set-function-tag-change-propagates-through-getatt-references."""
from __future__ import annotations

import json
import time


from behavioral_harness import tags

CHECK = "deploy-change-set-function-tag-change-propagates-through-getatt-references"
GROUP = "deploy"
SERVICES = ["cloudformation"]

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


_CODE = "def handler(event, context):\n    return {'ok': True}\n"


def _template(prefix, tag_value):
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Role": {"Type": "AWS::IAM::Role", "Properties": {
                "RoleName": f"{prefix}-role", "AssumeRolePolicyDocument": trust}},
            "Function": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": f"{prefix}-fn", "Runtime": "python3.12",
                "Handler": "index.handler", "Role": {"Fn::GetAtt": ["Role", "Arn"]},
                "Code": {"ZipFile": _CODE},
                "Tags": [{"Key": "Stage", "Value": tag_value}]}},
            "Rule": {"Type": "AWS::Events::Rule", "Properties": {
                "Name": f"{prefix}-rule", "State": "ENABLED",
                "EventPattern": {"source": [f"{prefix}.source"]},
                "Targets": [{"Id": "fn", "Arn": {"Fn::GetAtt": ["Function", "Arn"]}}]}},
            "Permission": {"Type": "AWS::Lambda::Permission", "Properties": {
                "Action": "lambda:InvokeFunction", "Principal": "events.amazonaws.com",
                "FunctionName": {"Fn::GetAtt": ["Function", "Arn"]},
                "SourceArn": {"Fn::GetAtt": ["Rule", "Arn"]}}},
        },
    })


def _change_set(cf, change_set_id, budget_s):
    """Poll DescribeChangeSet until CREATE_COMPLETE or FAILED; return every page's Changes."""
    deadline = time.monotonic() + budget_s
    while True:
        first = cf.describe_change_set(ChangeSetName=change_set_id)
        if first["Status"] in ("CREATE_COMPLETE", "FAILED"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {first['Status']!r} after {budget_s:.0f}s")
        time.sleep(2)
    assert first["Status"] == "CREATE_COMPLETE", f"change set ended {first['Status']!r}"
    return paginate(cf, "describe_change_set", "Changes", ChangeSetName=change_set_id), first


def _rows(changes):
    """Per logical id: (Action, Replacement, sorted detail tuples)."""
    out = {}
    for change in changes:
        rc = change["ResourceChange"]
        details = sorted(
            (d["Target"].get("Attribute"), d["Target"].get("Name"),
             d["Target"].get("RequiresRecreation"), d.get("Evaluation"),
             d.get("ChangeSource"), d.get("CausingEntity"))
            for d in rc["Details"]
        )
        out[rc["LogicalResourceId"]] = (rc["Action"], rc.get("Replacement"), details)
    return out


@tags("axis:happy-path", "cap:c2", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """An UPDATE change set that only retags a function lists its GetAtt consumers as Dynamic.

    The rule target is a Modify without replacement; the permission may be recreated (Conditional).
    """
    cf = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-xsvc-csgetatt-")

    def budget():
        return max(60.0, min(600.0, (ctx.time_left() or 900.0) - 120.0))

    stack_id = create_stack(ctx, cf, stack, _template(stack, "blue"),
                            Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=budget())
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )

    change_set_id = cf.create_change_set(
        StackName=stack_id, ChangeSetName="retag-function", ChangeSetType="UPDATE",
        TemplateBody=_template(stack, "green"), Capabilities=["CAPABILITY_NAMED_IAM"],
    )["Id"]
    changes, first = _change_set(cf, change_set_id, budget())
    assert first["ExecutionStatus"] == "AVAILABLE", (
        f"change set ExecutionStatus {first['ExecutionStatus']!r}"
    )
    want = {
        "Function": ("Modify", "False", [
            ("Properties", "Tags", "Never", "Static", "DirectModification", None)]),
        "Rule": ("Modify", "False", [
            ("Properties", "Targets", "Never", "Dynamic", "ResourceAttribute", "Function.Arn")]),
        "Permission": ("Modify", "Conditional", sorted([
            ("Properties", "FunctionName", "Always", "Dynamic", "ResourceAttribute",
             "Function.Arn"),
            ("Properties", "SourceArn", "Always", "Dynamic", "ResourceAttribute", "Rule.Arn"),
        ])),
    }
    got = _rows(changes)
    assert got == want, f"change set rows {got!r}, expected {want!r}"

    # Creating a change set changes nothing: the stack is still at its created template.
    stack_now = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    assert stack_now["StackStatus"] == "CREATE_COMPLETE", (
        f"stack moved to {stack_now['StackStatus']!r} before the change set ran"
    )
    body = cf.get_template(StackName=stack_id, TemplateStage="Original")["TemplateBody"]
    if isinstance(body, str):
        body = json.loads(body)
    tag = body["Resources"]["Function"]["Properties"]["Tags"]
    assert tag == [{"Key": "Stage", "Value": "blue"}], f"stack template tags {tag!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
