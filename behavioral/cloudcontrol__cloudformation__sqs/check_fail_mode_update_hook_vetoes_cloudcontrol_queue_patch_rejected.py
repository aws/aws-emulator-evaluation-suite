"""fail-mode-update-hook-vetoes-cloudcontrol-queue-patch-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fail-mode-update-hook-vetoes-cloudcontrol-queue-patch-rejected"
GROUP = "cloudcontrol"
SERVICES = ["cloudcontrol", "cloudformation", "sqs"]

_JUDGE_SOURCE = """
import os

def handler(event, context):
    model = (event.get("requestData") or {}).get("targetModel") or {}
    delay = str((model.get("resourceProperties") or {}).get("DelaySeconds"))
    verdict = {"clientRequestToken": event.get("clientRequestToken")}
    if delay == os.environ["REFUSED_DELAY"]:
        verdict.update(hookStatus="FAILED", errorCode="NonCompliant",
                       message="delivery delay is not allowed")
    else:
        verdict.update(hookStatus="SUCCESS", message="delivery delay is allowed")
    return verdict
"""

_STACK_DONE = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
               "DELETE_COMPLETE", "DELETE_FAILED"}
_NO_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"


def _template(alias: str, function: str, refused_delay: str) -> str:
    """A FAIL-mode Lambda hook on Cloud Control updates of SQS queues, with its function and roles."""
    trust = lambda service: {"Version": "2012-10-17", "Statement": [{  # noqa: E731
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": {
        "FunctionRole": {"Type": "AWS::IAM::Role", "Properties": {
            "AssumeRolePolicyDocument": trust("lambda.amazonaws.com")}},
        "Judge": {"Type": "AWS::Lambda::Function", "Properties": {
            "FunctionName": function, "Runtime": "python3.13", "Handler": "index.handler",
            "Timeout": 10, "Role": {"Fn::GetAtt": ["FunctionRole", "Arn"]},
            "Environment": {"Variables": {"REFUSED_DELAY": refused_delay}},
            "Code": {"ZipFile": _JUDGE_SOURCE}}},
        "HookRole": {"Type": "AWS::IAM::Role", "Properties": {
            "AssumeRolePolicyDocument": trust("hooks.cloudformation.amazonaws.com"),
            "Policies": [{"PolicyName": "invoke-judge", "PolicyDocument": {
                "Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Action": "lambda:InvokeFunction",
                    "Resource": {"Fn::GetAtt": ["Judge", "Arn"]}}]}}]}},
        "Hook": {"Type": "AWS::CloudFormation::LambdaHook", "Properties": {
            "Alias": alias, "LambdaFunction": {"Fn::GetAtt": ["Judge", "Arn"]},
            "ExecutionRole": {"Fn::GetAtt": ["HookRole", "Arn"]},
            "FailureMode": "FAIL", "HookStatus": "ENABLED",
            "TargetOperations": ["CLOUD_CONTROL"],
            "TargetFilters": {"Actions": ["UPDATE"], "InvocationPoints": ["PRE_PROVISION"],
                              "TargetNames": ["AWS::SQS::Queue"]}}},
    }, "Outputs": {"HookArn": {"Value": {"Fn::GetAtt": ["Hook", "HookArn"]}}}})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a call that answers raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused and answered {answer!r}")


def _stack_status(cf, stack_id: str, wanted: set, budget_s: float) -> str:
    """Poll the stack until its status is one of ``wanted``; raise if the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in wanted:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)


def _drop_stack(cf, holder: dict) -> None:
    """Delete the hook stack, if it was accepted, and wait for DELETE_COMPLETE."""
    stack_id = holder.get("id")
    if stack_id is None:
        return
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status == "CREATE_IN_PROGRESS":
        _stack_status(cf, stack_id, _STACK_DONE, 600.0)
    cf.delete_stack(StackName=stack_id)
    final = _stack_status(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"}, 600.0)
    assert final == "DELETE_COMPLETE", f"hook stack delete ended {final!r}"


def _reap_log_group(logs, name: str, budget_s: float = 120.0) -> None:
    """Delete the function's log group until three reads in a row find it absent."""
    deadline = time.monotonic() + budget_s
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
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept coming back for {budget_s:.0f}s")
            time.sleep(2)


def _settle(cc, token: str, what: str) -> dict:
    """Poll a Cloud Control request until it leaves PENDING and IN_PROGRESS; return its status."""
    deadline = time.monotonic() + 180.0
    pause = 2.0
    while True:
        status = cc.get_resource_request_status(RequestToken=token)
        if status["ProgressEvent"]["OperationStatus"] not in ("PENDING", "IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} unsettled: {status['ProgressEvent']!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)


def _patch_delay(cc, url: str, seconds: int) -> dict:
    """Ask Cloud Control to set the queue's DelaySeconds; return the settled request status."""
    patch = json.dumps([{"op": "replace", "path": "/DelaySeconds", "value": seconds}])
    token = cc.update_resource(TypeName="AWS::SQS::Queue", Identifier=url,
                               PatchDocument=patch)["ProgressEvent"]["RequestToken"]
    return _settle(cc, token, f"DelaySeconds={seconds} patch")


def _delay(sqs, url: str) -> str:
    """The DelaySeconds attribute SQS reports for the queue."""
    return sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["DelaySeconds"])[
        "Attributes"]["DelaySeconds"]


def _hook_events(status: dict, alias: str) -> list:
    """(status, failure mode) of the hook events a request status reports for hook ``alias``."""
    return [(h.get("HookStatus"), h.get("FailureMode"))
            for h in status.get("HooksProgressEvent", []) if h.get("HookTypeName") == alias]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A FAIL-mode hook filtered to UPDATE leaves Cloud Control creates alone and vetoes the queue
    patch it finds non-compliant: the request fails and SQS keeps the previous DelaySeconds.
    """
    cf = ctx.client("cloudformation")
    cc = ctx.client("cloudcontrol")
    sqs = ctx.client("sqs")
    logs = ctx.client("logs")

    alias = f"Simreal::Ccpatch::H{uuid.uuid4().hex[:10]}"
    function = ctx.unique_name("sim2real-xsvc-ccjudge-")
    queue = ctx.unique_name("sim2real-xsvc-ccpatch-")

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{function}"))
    holder: dict = {}
    ctx.on_cleanup(lambda: _drop_stack(cf, holder))
    holder["id"] = cf.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-ccpatchhook-"),
        TemplateBody=_template(alias, function, "7"), Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": alias}])["StackId"]
    created = _stack_status(cf, holder["id"], _STACK_DONE, 600.0)
    assert created == "CREATE_COMPLETE", f"hook stack ended {created!r}"
    hook = cf.describe_type(Type="HOOK", TypeName=alias)
    assert hook["TypeName"] == alias, f"the registry describes the hook as {hook['TypeName']!r}"

    # The hook targets UPDATE only, so the create runs without it.
    ctx.on_cleanup(_teardown(
        lambda: sqs.delete_queue(QueueUrl=sqs.get_queue_url(QueueName=queue)["QueueUrl"]),
        _NO_QUEUE))
    token = cc.create_resource(TypeName="AWS::SQS::Queue", DesiredState=json.dumps({
        "QueueName": queue, "Tags": [{"Key": "sim2real", "Value": queue}]}))[
        "ProgressEvent"]["RequestToken"]
    made = _settle(cc, token, "queue create")
    assert (made["ProgressEvent"]["OperationStatus"], _hook_events(made, alias)) == (
        "SUCCESS", []), f"queue create request: {made!r}"
    url = sqs.get_queue_url(QueueName=queue)["QueueUrl"]
    assert made["ProgressEvent"].get("Identifier") == url, (
        f"Cloud Control identifies the queue as {made['ProgressEvent'].get('Identifier')!r}")

    allowed = _patch_delay(cc, url, 3)
    assert (allowed["ProgressEvent"]["OperationStatus"], _hook_events(allowed, alias)[-1:]) == (
        "SUCCESS", [("HOOK_COMPLETE_SUCCEEDED", "FAIL")]), f"allowed patch request: {allowed!r}"
    assert _delay(sqs, url) == "3", "SQS does not report the allowed DelaySeconds"

    vetoed = _patch_delay(cc, url, 7)
    event = vetoed["ProgressEvent"]
    assert (event["OperationStatus"], event["Operation"], event.get("ErrorCode")) == (
        "FAILED", "UPDATE", None), f"the refused patch request ended {event!r}"
    assert _hook_events(vetoed, alias)[-1:] == [("HOOK_COMPLETE_FAILED", "FAIL")], (
        f"hook events on the refused patch: {vetoed.get('HooksProgressEvent')!r}")
    kept = _delay(sqs, url)
    assert kept == "3", f"SQS reports DelaySeconds {kept!r} after the vetoed patch"
    model = json.loads(cc.get_resource(TypeName="AWS::SQS::Queue", Identifier=url)[
        "ResourceDescription"]["Properties"])
    assert model.get("DelaySeconds") == 3, f"Cloud Control reads the queue as {model!r}"

    again = _patch_delay(cc, url, 5)
    assert again["ProgressEvent"]["OperationStatus"] == "SUCCESS", f"patch to 5: {again!r}"
    moved = _delay(sqs, url)
    assert moved == "5", f"SQS reports DelaySeconds {moved!r} after the allowed patch"

    _drop_stack(cf, holder)
    gone = _refusal(lambda: cf.describe_type(Type="HOOK", TypeName=alias))
    assert gone == ("TypeNotFoundException", f"The type '{alias}' cannot be found."), (
        f"the hook still reads as {gone!r} after its stack was deleted")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
