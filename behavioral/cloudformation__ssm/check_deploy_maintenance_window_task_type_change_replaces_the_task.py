"""deploy-maintenance-window-task-type-change-replaces-the-task."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-maintenance-window-task-type-change-replaces-the-task"
GROUP = "deploy"
SERVICES = ["cloudformation", "ssm"]

_TASK_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_STACK_END = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
              "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
              "UPDATE_ROLLBACK_FAILED"}


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return min(cap, left - 60.0) if left else cap


def _stack_status(cfn, stack_id: str, ctx) -> str:
    """Poll to a terminal stack status; a stack in REVIEW_IN_PROGRESS keeps the poll going."""
    deadline = time.monotonic() + _budget(ctx, 400.0)
    last = None
    while time.monotonic() < deadline:
        last = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if last in _STACK_END:
            return last
        time.sleep(2)
    raise AssertionError(f"stack status still {last!r} when the wait ran out")


def _delete_stack(cfn, stack_id: str, ctx) -> None:
    cfn.delete_stack(StackName=stack_id)
    end = _stack_status(cfn, stack_id, ctx)
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"deleting the stack ended {end!r}")


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal; a call that succeeds raises with its result."""
    try:
        res = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call should have been refused but returned {res!r}")


def _task_changes(cfn, stack_id: str, name: str, ctx) -> list[dict]:
    """Wait for change set ``name`` to be executable and return its ResourceChange for Task."""
    deadline = time.monotonic() + _budget(ctx, 180.0)
    cs = {}
    while time.monotonic() < deadline:
        cs = cfn.describe_change_set(StackName=stack_id, ChangeSetName=name)
        if cs["Status"] == "FAILED":
            raise AssertionError(f"change set {name!r} failed: {cs.get('StatusReason')!r}")
        if cs["Status"] == "CREATE_COMPLETE" and cs.get("ExecutionStatus") == "AVAILABLE":
            return [c["ResourceChange"] for c in cs["Changes"]
                    if c["ResourceChange"]["LogicalResourceId"] == "Task"]
        time.sleep(2)
    raise AssertionError(f"change set {name!r} never became available; last {cs.get('Status')!r}")


def _template(names: dict, kind: str, description: str) -> str:
    sub_doc = "arn:${AWS::Partition}:ssm:${AWS::Region}:${AWS::AccountId}:"
    if kind == "automation":
        task = {"TaskType": "AUTOMATION", "TaskArn": {"Ref": "AutoDoc"},
                "TaskInvocationParameters": {"MaintenanceWindowAutomationParameters": {
                    "DocumentVersion": "$DEFAULT"}}}
    else:
        task = {"TaskType": "RUN_COMMAND", "TaskArn": {"Ref": "CmdDoc"},
                "Targets": [{"Key": "WindowTargetIds", "Values": [{"Ref": "Target"}]}],
                "MaxConcurrency": "1", "MaxErrors": "0",
                "TaskInvocationParameters": {"MaintenanceWindowRunCommandParameters": {
                    "Comment": "fixed echo"}}}
    task.update({"WindowId": {"Ref": "Window"}, "Priority": 1, "Description": description,
                 "Name": names["task"], "ServiceRoleArn": {"Fn::GetAtt": ["Role", "Arn"]}})
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Role": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "ssm.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]},
                "Policies": [{"PolicyName": "run-own-documents", "PolicyDocument": {
                    "Version": "2012-10-17", "Statement": [{
                        "Effect": "Allow",
                        "Action": ["ssm:StartAutomationExecution", "ssm:SendCommand"],
                        "Resource": [
                            {"Fn::Sub": sub_doc + "automation-definition/" + names["auto"] + ":*"},
                            {"Fn::Sub": sub_doc + "document/" + names["cmd"]}]}]}}],
                "Tags": [{"Key": "sim2real", "Value": CHECK}],
            }},
            "AutoDoc": {"Type": "AWS::SSM::Document", "Properties": {
                "Name": names["auto"], "DocumentType": "Automation",
                "Content": {"schemaVersion": "0.3", "description": "Pauses one second.",
                            "mainSteps": [{"name": "pause", "action": "aws:sleep",
                                           "inputs": {"Duration": "PT1S"}}]},
                "Tags": [{"Key": "sim2real", "Value": CHECK}],
            }},
            "CmdDoc": {"Type": "AWS::SSM::Document", "Properties": {
                "Name": names["cmd"], "DocumentType": "Command",
                "Content": {"schemaVersion": "2.2", "description": "Prints a fixed line.",
                            "mainSteps": [{"action": "aws:runShellScript", "name": "say",
                                           "inputs": {"runCommand": ["echo window-task"]}}]},
                "Tags": [{"Key": "sim2real", "Value": CHECK}],
            }},
            "Window": {"Type": "AWS::SSM::MaintenanceWindow", "Properties": {
                "Name": names["window"], "Schedule": "cron(0 4 ? * SUN *)", "Duration": 1,
                "Cutoff": 0, "AllowUnassociatedTargets": False,
                "Tags": [{"Key": "sim2real", "Value": CHECK}],
            }},
            "Target": {"Type": "AWS::SSM::MaintenanceWindowTarget", "Properties": {
                "WindowId": {"Ref": "Window"}, "ResourceType": "INSTANCE",
                "Targets": [{"Key": "tag:sim2real-mw-task", "Values": [names["tag"]]}],
            }},
            "Task": {"Type": "AWS::SSM::MaintenanceWindowTask", "Properties": task},
        },
        "Outputs": {"WindowId": {"Value": {"Ref": "Window"}},
                    "TaskId": {"Value": {"Fn::GetAtt": ["Task", "WindowTaskId"]}}},
    })


def _outputs(cfn, stack_id: str) -> dict:
    return {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack_id)["Stacks"][0].get("Outputs", [])}


def _apply(cfn, stack_id: str, body: str, label: str, ctx) -> dict:
    """Create and execute an update change set; return the Task change it planned."""
    name = label
    cfn.create_change_set(StackName=stack_id, ChangeSetName=name, TemplateBody=body,
                          Capabilities=["CAPABILITY_IAM"])
    changes = _task_changes(cfn, stack_id, name, ctx)
    assert len(changes) == 1, f"change set {label!r} must plan one Task change; got {changes!r}"
    cfn.execute_change_set(StackName=stack_id, ChangeSetName=name)
    end = _stack_status(cfn, stack_id, ctx)
    assert end == "UPDATE_COMPLETE", f"change set {label!r} must apply; the stack ended {end!r}"
    return changes[0]


def _window_task_ids(ssm, window_id: str) -> list[str]:
    pages = ssm.get_paginator("describe_maintenance_window_tasks").paginate(WindowId=window_id)
    return sorted(t["WindowTaskId"] for p in pages for t in p["Tasks"])


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """TaskType of AWS::SSM::MaintenanceWindowTask is create-only: a Description change keeps the
    WindowTaskId, while a TaskType change plans and performs a replacement that SSM shows as a new
    task on the same window, the old WindowTaskId gone.
    """
    cfn = ctx.client("cloudformation")
    ssm = ctx.client("ssm")
    names = {"auto": ctx.unique_name("sim2real-xsvc-mwtt-auto-"),
             "cmd": ctx.unique_name("sim2real-xsvc-mwtt-cmd-"),
             "window": ctx.unique_name("sim2real-xsvc-mwtt-"),
             "task": ctx.unique_name("sim2real-xsvc-mwtt-task-"),
             "tag": ctx.unique_name("nomatch-")}

    stack_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-mwtt-stk-"),
        TemplateBody=_template(names, "automation", "first"),
        Capabilities=["CAPABILITY_IAM"], Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete_stack(cfn, sid, ctx))
    end = _stack_status(cfn, stack_id, ctx)
    assert end == "CREATE_COMPLETE", f"the stack must deploy; it ended {end!r}"

    out = _outputs(cfn, stack_id)
    window_id, first_id = out["WindowId"], out["TaskId"]
    assert _TASK_ID.match(first_id), f"WindowTaskId must be a lowercase UUID; got {first_id!r}"
    live = ssm.get_maintenance_window_task(WindowId=window_id, WindowTaskId=first_id)
    assert (live["TaskType"], live["TaskArn"], live["Description"]) == (
        "AUTOMATION", names["auto"], "first"), (
        f"SSM must hold the deployed automation task; got {(live['TaskType'], live.get('Description'))!r}")

    modify = _apply(cfn, stack_id, _template(names, "automation", "second"), "describe", ctx)
    assert (modify["Action"], modify["Replacement"]) == ("Modify", "False"), (
        f"a Description change must be planned in place; got {(modify['Action'], modify['Replacement'])!r}")
    assert _outputs(cfn, stack_id)["TaskId"] == first_id, "a Description change must keep the WindowTaskId"
    live = ssm.get_maintenance_window_task(WindowId=window_id, WindowTaskId=first_id)
    assert live["Description"] == "second", f"SSM must show the new Description; got {live.get('Description')!r}"

    replace = _apply(cfn, stack_id, _template(names, "command", "second"), "retype", ctx)
    assert (replace["Action"], replace["Replacement"]) == ("Modify", "True"), (
        f"a TaskType change must be planned as a replacement; got {(replace['Action'], replace['Replacement'])!r}")
    recreate = {d["Target"].get("Name"): d["Target"].get("RequiresRecreation")
                for d in replace["Details"] if d["Target"].get("Attribute") == "Properties"}
    assert recreate.get("TaskType") == "Always", (
        f"TaskType must be the property that always requires recreation; got {recreate!r}")

    out = _outputs(cfn, stack_id)
    second_id = out["TaskId"]
    assert out["WindowId"] == window_id, "replacing the task must not replace its window"
    assert _TASK_ID.match(second_id) and second_id != first_id, (
        f"the replacement must carry a new WindowTaskId; new is {second_id!r}, old was same={second_id == first_id}")
    live = ssm.get_maintenance_window_task(WindowId=window_id, WindowTaskId=second_id)
    assert (live["TaskType"], live["TaskArn"]) == ("RUN_COMMAND", names["cmd"]), (
        f"SSM must hold the replacement as a Run Command task; got {(live['TaskType'], live['TaskArn'])!r}")
    assert _window_task_ids(ssm, window_id) == [second_id], (
        f"the window must list only the replacement task; got {len(_window_task_ids(ssm, window_id))} ids")
    code, message = _refused(
        lambda: ssm.get_maintenance_window_task(WindowId=window_id, WindowTaskId=first_id))
    got = (code, message.replace(first_id, "<id>"))
    assert got == ("DoesNotExistException", "Maintenance window task <id> does not exist"), (
        f"the replaced WindowTaskId must be gone; got {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
