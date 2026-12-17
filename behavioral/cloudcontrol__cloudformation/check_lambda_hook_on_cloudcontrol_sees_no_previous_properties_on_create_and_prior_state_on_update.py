"""lambda-hook-on-cloudcontrol-sees-no-previous-properties-on-create-and-prior-state-on-update."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-hook-on-cloudcontrol-sees-no-previous-properties-on-create-and-prior-state-on-update"
GROUP = "cloudcontrol"
SERVICES = ["cloudcontrol", "cloudformation"]

_TARGET = "AWS::SSM::Parameter"

# The hook function reports, in its message, what the invocation input carried.
_INSPECTOR = """
import json
def handler(event, context):
    model = (event.get("requestData") or {}).get("targetModel") or {}
    before = model.get("previousResourceProperties")
    after = model.get("resourceProperties") or {}
    summary = {
        "point": event.get("actionInvocationPoint"),
        "before_empty": not before,
        "before_value": (before or {}).get("Value"),
        "after_value": after.get("Value"),
    }
    return {"hookStatus": "SUCCESS", "message": json.dumps(summary, sort_keys=True),
            "clientRequestToken": event.get("clientRequestToken")}
"""

_STACK_DONE = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}
_ROLE_NOT_READY = ("accessdenied", "access denied", "not authorized", "unable to assume")


def _trust(service: str) -> dict:
    return {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}


def _hook_stack_body(alias: str, function_name: str) -> str:
    """A stack holding the inspecting function, the role hooks use to call it, and the hook."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "InspectorRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": _trust("lambda.amazonaws.com")}},
            "Inspector": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": function_name, "Runtime": "python3.13",
                "Handler": "index.handler", "Timeout": 15, "MemorySize": 128,
                "Role": {"Fn::GetAtt": ["InspectorRole", "Arn"]},
                "Code": {"ZipFile": _INSPECTOR}}},
            "CallerRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": _trust("hooks.cloudformation.amazonaws.com"),
                "Policies": [{"PolicyName": "invoke-inspector", "PolicyDocument": {
                    "Version": "2012-10-17", "Statement": [{
                        "Effect": "Allow", "Action": "lambda:InvokeFunction",
                        "Resource": {"Fn::GetAtt": ["Inspector", "Arn"]}}]}}]}},
            "Watcher": {"Type": "AWS::CloudFormation::LambdaHook", "Properties": {
                "Alias": alias, "LambdaFunction": {"Fn::GetAtt": ["Inspector", "Arn"]},
                "ExecutionRole": {"Fn::GetAtt": ["CallerRole", "Arn"]},
                "HookStatus": "ENABLED", "FailureMode": "FAIL",
                "TargetOperations": ["CLOUD_CONTROL"],
                "TargetFilters": {"Actions": ["CREATE", "UPDATE"],
                                  "InvocationPoints": ["PRE_PROVISION"],
                                  "TargetNames": [_TARGET]}}},
        },
    })


def _stack_status(cf, stack_id: str, done, budget_s: float) -> str:
    """Poll the stack until its status is in ``done``; return that status."""
    stop = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in done:
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_stack(cf, stack_id: str) -> None:
    """Delete the stack (after any create in flight settles) and require DELETE_COMPLETE."""
    current = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if current == "DELETE_COMPLETE":
        return
    if current == "CREATE_IN_PROGRESS":
        _stack_status(cf, stack_id, _STACK_DONE, 600.0)
    cf.delete_stack(StackName=stack_id)
    final = _stack_status(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"}, 600.0)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"hook stack delete ended {final!r}")


def _drop_log_group(logs, name: str, budget_s: float = 60.0) -> None:
    """Remove the function's log group until three reads in a row find it absent."""
    stop = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = [g for g in logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
                 if g["logGroupName"] == name]
        if found:
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > stop:
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(2)


def _drop_parameter(ssm, name: str) -> None:
    try:
        ssm.delete_parameter(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise


def _await_request(cc, token: str, budget_s: float = 180.0) -> dict:
    """GetResourceRequestStatus once the request has left PENDING / IN_PROGRESS."""
    stop = time.monotonic() + budget_s
    while True:
        answer = cc.get_resource_request_status(RequestToken=token)
        if answer["ProgressEvent"]["OperationStatus"] not in ("PENDING", "IN_PROGRESS"):
            return answer
        if time.monotonic() > stop:
            raise AssertionError(f"request still {answer['ProgressEvent']!r} after {budget_s}s")
        time.sleep(2)


def _hook_reasons(cf, hooks_token: str, alias: str) -> list:
    """(status, reason) of each result CloudFormation keeps for the hook on one request."""
    rows, kwargs = [], {"TargetType": "CLOUD_CONTROL", "TargetId": hooks_token}
    while True:
        page = cf.list_hook_results(**kwargs)
        rows.extend((r.get("Status"), r.get("HookStatusReason"))
                    for r in page["HookResults"] if r.get("TypeName") == alias)
        if not page.get("NextToken"):
            return rows
        kwargs["NextToken"] = page["NextToken"]


def _summary(cf, answer: dict, alias: str) -> dict:
    """The inspector's report, read back from CloudFormation's hook results for the request."""
    token = answer["ProgressEvent"].get("HooksRequestToken")
    assert isinstance(token, str) and token, f"the request carries no hooks token: {answer!r}"
    rows = _hook_reasons(cf, token, alias)
    assert len(rows) == 1 and rows[0][0] == "HOOK_COMPLETE_SUCCEEDED", (
        f"hook results for the request: {rows!r}")
    # The reason CloudFormation keeps is the message the function returned.
    reason = rows[0][1] or ""
    try:
        return json.loads(reason)
    except ValueError:
        raise AssertionError(f"hook result reason is not the function's report: {reason!r}") from None


def _create_first(ctx, cc, ssm, value: str, attempts: int = 6):
    """Create a parameter through Cloud Control, retrying only while the hook role propagates."""
    seen = []
    for i in range(attempts):
        name = ctx.unique_name("sim2real-xsvc-lhk-")
        ctx.on_cleanup(lambda n=name: _drop_parameter(ssm, n))
        token = cc.create_resource(TypeName=_TARGET, DesiredState=json.dumps({
            "Name": name, "Type": "String", "Value": value,
            "Tags": {"sim2real": name}}))["ProgressEvent"]["RequestToken"]
        answer = _await_request(cc, token)
        if answer["ProgressEvent"]["OperationStatus"] == "SUCCESS":
            return name, answer
        messages = [h.get("HookStatusMessage") or "" for h in answer.get("HooksProgressEvent", [])]
        seen.append((answer["ProgressEvent"], messages))
        assert messages and all(any(m in msg.lower() for m in _ROLE_NOT_READY)
                                for msg in messages), f"create refused for another reason: {seen!r}"
        # poll-interval: backoff while the new hook role propagates through IAM.
        time.sleep(min(2 * 2 ** i, 20))
    raise AssertionError(f"the hook's role never became usable: {seen!r}")


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Lambda hook on Cloud Control gets empty previousResourceProperties for a CreateResource and
    the resource's current properties for an UpdateResource, beside the proposed ones each time.

    Reference: https://docs.aws.amazon.com/cloudformation-cli/latest/hooks-userguide/lambda-hooks-create-lambda-function.html
    """
    cf = ctx.client("cloudformation")
    cc = ctx.client("cloudcontrol")
    ssm = ctx.client("ssm")
    logs = ctx.client("logs")

    alias = f"Simreal::Prevprops::H{uuid.uuid4().hex[:10]}"
    function_name = ctx.unique_name("sim2real-xsvc-lhkfn-")
    ctx.on_cleanup(lambda: _drop_log_group(logs, f"/aws/lambda/{function_name}"))
    stack_name = ctx.unique_name("sim2real-xsvc-lhkst-")
    stack_id = cf.create_stack(StackName=stack_name,
                               TemplateBody=_hook_stack_body(alias, function_name),
                               Capabilities=["CAPABILITY_IAM"],
                               Tags=[{"Key": "sim2real", "Value": stack_name}])["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cf, stack_id))
    status = _stack_status(cf, stack_id, _STACK_DONE, 600.0)
    assert status == "CREATE_COMPLETE", f"the hook stack ended {status!r}"

    first, second = f"v1-{uuid.uuid4().hex[:8]}", f"v2-{uuid.uuid4().hex[:8]}"
    name, created = _create_first(ctx, cc, ssm, first)
    on_create = _summary(cf, created, alias)
    assert on_create == {"point": "CREATE_PRE_PROVISION", "before_empty": True,
                         "before_value": None, "after_value": first}, (
        f"the hook saw on create: {on_create!r}")
    assert ssm.get_parameter(Name=name)["Parameter"]["Value"] == first, "SSM lacks the created value"

    patched = _await_request(cc, cc.update_resource(
        TypeName=_TARGET, Identifier=name,
        PatchDocument=json.dumps([{"op": "replace", "path": "/Value", "value": second}]),
    )["ProgressEvent"]["RequestToken"])
    assert patched["ProgressEvent"]["OperationStatus"] == "SUCCESS", (
        f"the update ended {patched['ProgressEvent']!r}")
    on_update = _summary(cf, patched, alias)
    assert on_update == {"point": "UPDATE_PRE_PROVISION", "before_empty": False,
                         "before_value": first, "after_value": second}, (
        f"the hook saw on update: {on_update!r}")
    assert ssm.get_parameter(Name=name)["Parameter"]["Value"] == second, "SSM lacks the patched value"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
