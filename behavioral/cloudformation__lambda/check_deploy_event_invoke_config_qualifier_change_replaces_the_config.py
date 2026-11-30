"""deploy-event-invoke-config-qualifier-change-replaces-the-config."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-event-invoke-config-qualifier-change-replaces-the-config"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_STACK_TERMINAL = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "UPDATE_FAILED", "DELETE_COMPLETE", "DELETE_FAILED",
}
_CHANGE_SET_TERMINAL = {"CREATE_COMPLETE", "FAILED", "DELETE_COMPLETE", "DELETE_FAILED"}
_HANDLER = "def handler(event, context):\n    return {'handled': True}\n"


def _template(qualifier) -> str:
    """A function, its first version and one asynchronous-invoke config on ``qualifier``."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Runner": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": trust,
                "Tags": [{"Key": "sim2real", "Value": CHECK}]}},
            "Worker": {"Type": "AWS::Lambda::Function", "Properties": {
                "Runtime": "python3.13", "Handler": "index.handler",
                "Role": {"Fn::GetAtt": ["Runner", "Arn"]},
                "Code": {"ZipFile": _HANDLER}, "MemorySize": 128, "Timeout": 3,
                "Tags": [{"Key": "sim2real", "Value": CHECK}]}},
            "FirstVersion": {"Type": "AWS::Lambda::Version", "Properties": {
                "FunctionName": {"Ref": "Worker"}}},
            "AsyncSettings": {"Type": "AWS::Lambda::EventInvokeConfig", "Properties": {
                "FunctionName": {"Ref": "Worker"}, "Qualifier": qualifier,
                "MaximumRetryAttempts": 0, "MaximumEventAgeInSeconds": 120}},
        },
    })


def _settle(read, terminal: set, what: str, budget_s: float):
    """Poll ``read()`` until its status is terminal, raising when ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        status, body = read()
        if status in terminal:
            return status, body
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _stack(cfn, name: str):
    stack = cfn.describe_stacks(StackName=name)["Stacks"][0]
    return stack["StackStatus"], stack


def _remove_stack(cfn, name: str) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; a stack already gone is fine."""
    try:
        cfn.delete_stack(StackName=name)
        _settle(lambda: _stack(cfn, name), _STACK_TERMINAL, f"stack {name} delete", 300)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError" and "does not exist" in (
            exc.response["Error"]["Message"]
        ):
            return
        raise
    status, _ = _stack(cfn, name)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack {name} ended its delete as {status}")


def _missing_config(lam, function: str, qualifier: str):
    """(code, message) of reading an async-invoke config that must not exist."""
    try:
        found = lam.get_function_event_invoke_config(FunctionName=function, Qualifier=qualifier)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a config on {qualifier!r} was expected to be absent but read {found!r}")


def _assert_no_config(answer: tuple[str, str], function: str, qualifier: str, when: str) -> None:
    """The read is refused as not found, naming the qualified function that holds no config."""
    code, message = answer
    assert code == "ResourceNotFoundException", f"{when}: the read answered code {code!r}"
    suffix = " doesn't have an EventInvokeConfig"
    assert message.startswith("The function ") and message.endswith(suffix), (
        f"{when}: the not-found message reads {message!r}"
    )
    named = message[len("The function "):-len(suffix)]
    assert named.endswith(f":function:{function}:{qualifier}"), (
        f"{when}: the not-found message names {named!r}, not the function on {qualifier!r}"
    )


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """Changing Qualifier on an AWS::Lambda::EventInvokeConfig replaces it: the change set says
    so, the config moves to the new qualifier with its settings, and the old qualifier has none.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-eventinvokeconfig.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    stack = ctx.unique_name("sim2real-xsvc-eicq-")

    ctx.on_cleanup(lambda: _remove_stack(cfn, stack))
    cfn.create_stack(
        StackName=stack, TemplateBody=_template("$LATEST"), Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    status, _ = _settle(lambda: _stack(cfn, stack), _STACK_TERMINAL, "stack create", 600)
    assert status == "CREATE_COMPLETE", f"the stack create ended {status!r}"

    function = cfn.describe_stack_resource(
        StackName=stack, LogicalResourceId="Worker",
    )["StackResourceDetail"]["PhysicalResourceId"]
    before = lam.get_function_event_invoke_config(FunctionName=function, Qualifier="$LATEST")
    assert (before.get("MaximumRetryAttempts"), before.get("MaximumEventAgeInSeconds")) == (0, 120), (
        f"the deployed $LATEST config read back as {before!r}"
    )
    assert before.get("FunctionArn", "").endswith(f":function:{function}:$LATEST"), (
        f"the deployed config's FunctionArn is {before.get('FunctionArn')!r}"
    )
    absent_on_version = _missing_config(lam, function, "1")
    _assert_no_config(absent_on_version, function, "1", "version 1 had no config yet")

    change_set = ctx.unique_name("sim2real-xsvc-eicq-cs-")
    cfn.create_change_set(
        StackName=stack, ChangeSetName=change_set, ChangeSetType="UPDATE",
        TemplateBody=_template({"Fn::GetAtt": ["FirstVersion", "Version"]}),
        Capabilities=["CAPABILITY_IAM"],
    )
    ctx.on_cleanup(lambda: _remove_change_set(cfn, stack, change_set))

    def _read_change_set():
        body = cfn.describe_change_set(StackName=stack, ChangeSetName=change_set)
        return body["Status"], body

    cs_status, described = _settle(_read_change_set, _CHANGE_SET_TERMINAL, "change set", 300)
    assert cs_status == "CREATE_COMPLETE", (
        f"the change set ended {cs_status!r}: {described.get('StatusReason')!r}"
    )
    changes = {c["ResourceChange"]["LogicalResourceId"]: c["ResourceChange"]
               for c in described["Changes"]}
    assert sorted(changes) == ["AsyncSettings"], f"the change set touches {sorted(changes)!r}"
    change = changes["AsyncSettings"]
    assert (change["Action"], change["Replacement"]) == ("Modify", "True"), (
        f"the Qualifier change was planned as {change['Action']!r} with Replacement "
        f"{change['Replacement']!r}, expected Modify with True"
    )
    qualifier_details = [d for d in change["Details"]
                         if d["Target"].get("Name") == "Qualifier"]
    assert [d["Target"].get("RequiresRecreation") for d in qualifier_details] == ["Always"], (
        f"the Qualifier detail rows are {qualifier_details!r}"
    )

    cfn.execute_change_set(StackName=stack, ChangeSetName=change_set)
    status, _ = _settle(lambda: _stack(cfn, stack), _STACK_TERMINAL, "stack update", 600)
    assert status == "UPDATE_COMPLETE", f"the stack update ended {status!r}"

    after = lam.get_function_event_invoke_config(FunctionName=function, Qualifier="1")
    assert (after.get("MaximumRetryAttempts"), after.get("MaximumEventAgeInSeconds")) == (0, 120), (
        f"the replacement config on version 1 read back as {after!r}"
    )
    assert after.get("FunctionArn", "").endswith(f":function:{function}:1"), (
        f"the replacement config's FunctionArn is {after.get('FunctionArn')!r}"
    )
    gone = _missing_config(lam, function, "$LATEST")
    _assert_no_config(gone, function, "$LATEST", "the replaced $LATEST config should be deleted")


def _remove_change_set(cfn, stack: str, change_set: str) -> None:
    """Delete a change set left unexecuted; an executed one or a deleted stack is already gone."""
    try:
        status = cfn.describe_change_set(StackName=stack, ChangeSetName=change_set)["ExecutionStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ChangeSetNotFound":
            return
        raise
    if status in ("AVAILABLE", "UNAVAILABLE"):
        cfn.delete_change_set(StackName=stack, ChangeSetName=change_set)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
