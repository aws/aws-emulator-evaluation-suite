"""custom-resource-failed-delete-response-records-delete-failed."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-resource-failed-delete-response-records-delete-failed"
GROUP = "custom-resources"
SERVICES = ["cloudformation", "iam", "lambda", "logs"]

_TERMINAL_BUDGET_S = 300.0
_REASON = "provider refuses delete"

_PROVIDER = """
import json, urllib.request
def handler(event, context):
    status = "FAILED" if event["RequestType"] == "Delete" else "SUCCESS"
    body = {"Status": status, "Reason": "%s", "PhysicalResourceId": "widget-1",
            "StackId": event["StackId"], "RequestId": event["RequestId"],
            "LogicalResourceId": event["LogicalResourceId"], "Data": {}}
    req = urllib.request.Request(event["ResponseURL"], data=json.dumps(body).encode(),
                                 method="PUT", headers={"Content-Type": ""})
    urllib.request.urlopen(req)
""" % _REASON


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _wait_terminal(cfn, stack_id: str) -> dict:
    deadline = time.monotonic() + _TERMINAL_BUDGET_S
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {_TERMINAL_BUDGET_S}s")
        time.sleep(2)


def _delete_retaining(cfn, stack_id: str) -> None:
    status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    kwargs = {"RetainResources": ["Widget"]} if status == "DELETE_FAILED" else {}
    cfn.delete_stack(StackName=stack_id, **kwargs)
    final = _wait_terminal(cfn, stack_id)
    if final["StackStatus"] == "DELETE_FAILED":
        cfn.delete_stack(StackName=stack_id, RetainResources=["Widget"])
        final = _wait_terminal(cfn, stack_id)
    if final["StackStatus"] != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final['StackStatus']!r}")


def _events(cfn, stack_id: str) -> list[dict]:
    out = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        out.extend(page["StackEvents"])
    return list(reversed(out))


@tags("axis:negative-delivery", "cap:c3", "cap:c4", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """When a Lambda-backed custom resource answers its Delete request with FAILED, the stack
    reaches DELETE_FAILED, the resource's last event is DELETE_FAILED carrying the provider's
    reason, and no DELETE_COMPLETE event is ever recorded for it.
    """
    cfn = ctx.client("cloudformation")
    logs = ctx.client("logs")
    stack = ctx.unique_name("sim2real-behav-crdelfail-")
    function_name = ctx.unique_name("sim2real-crdelfail-fn-")
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Role": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                        "Action": "sts:AssumeRole"}]},
                    "ManagedPolicyArns": [{"Fn::Sub": "arn:${AWS::Partition}:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"}],
                    "Tags": [{"Key": "sim2real", "Value": "true"}],
                },
            },
            "Provider": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": function_name, "Runtime": "python3.12",
                    "Handler": "index.handler", "Timeout": 30,
                    "Role": {"Fn::GetAtt": ["Role", "Arn"]}, "Code": {"ZipFile": _PROVIDER},
                    "Tags": [{"Key": "sim2real", "Value": "true"}],
                },
            },
            "Widget": {
                "Type": "Custom::Widget",
                "Properties": {"ServiceToken": {"Fn::GetAtt": ["Provider", "Arn"]}},
            },
        },
    }
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{function_name}"))
    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=json.dumps(template), Capabilities=["CAPABILITY_IAM"]
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete_retaining(cfn, sid))
    created = _wait_terminal(cfn, stack_id)
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"create ended {created['StackStatus']!r}: {created.get('StackStatusReason')!r}"
    )
    before = len(_events(cfn, stack_id))

    cfn.delete_stack(StackName=stack_id)
    final = _wait_terminal(cfn, stack_id)
    assert final["StackStatus"] == "DELETE_FAILED", (
        f"a refused custom-resource delete ended the stack {final['StackStatus']!r}"
    )
    widget = [
        (e["ResourceStatus"], e.get("ResourceStatusReason"))
        for e in _events(cfn, stack_id)[before:]
        if e["LogicalResourceId"] == "Widget"
    ]
    statuses = [s for s, _ in widget]
    assert "DELETE_COMPLETE" not in statuses, (
        f"Widget events of the refused delete include DELETE_COMPLETE: {widget!r}"
    )
    assert statuses and statuses[-1] == "DELETE_FAILED", f"Widget events of the delete: {widget!r}"
    resource = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Widget")[
        "StackResourceDetail"]
    assert resource["ResourceStatus"] == "DELETE_FAILED", f"Widget resource: {resource!r}"
    assert widget[-1][1] == resource.get("ResourceStatusReason"), (
        f"the DELETE_FAILED event reason {widget[-1][1]!r} differs from the resource's "
        f"{resource.get('ResourceStatusReason')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
