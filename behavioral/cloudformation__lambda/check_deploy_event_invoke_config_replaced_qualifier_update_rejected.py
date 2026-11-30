"""deploy-event-invoke-config-replaced-qualifier-update-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-event-invoke-config-replaced-qualifier-update-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_DONE = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}
_SOURCE = "def handler(event, context):\n    return 'ok'\n"


def _body(qualifier) -> str:
    """Role, function, published version, and an async-invoke config bound to ``qualifier``."""
    assume = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "lambda.amazonaws.com"}}]}
    resources = {
        "ExecRole": {"Type": "AWS::IAM::Role", "Properties": {
            "AssumeRolePolicyDocument": assume, "Tags": [{"Key": "sim2real", "Value": CHECK}]}},
        "Fn": {"Type": "AWS::Lambda::Function", "Properties": {
            "Runtime": "python3.13", "Handler": "index.handler", "Timeout": 3,
            "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]}, "Code": {"ZipFile": _SOURCE},
            "Tags": [{"Key": "sim2real", "Value": CHECK}]}},
        "Published": {"Type": "AWS::Lambda::Version", "Properties": {"FunctionName": {"Ref": "Fn"}}},
        "Retries": {"Type": "AWS::Lambda::EventInvokeConfig", "Properties": {
            "FunctionName": {"Ref": "Fn"}, "Qualifier": qualifier, "MaximumRetryAttempts": 1}},
    }
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources})


def _await_stack(cfn, name: str, budget_s: float) -> str:
    """The stack's first terminal status, polled every 2 s within ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=name)["Stacks"][0]["StackStatus"]
        if status in _DONE:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {name} was still {status} after {budget_s:.0f}s")
        time.sleep(2)


def _drop_stack(cfn, name: str) -> None:
    """Delete the stack and wait until it is gone; raise if the delete does not complete."""
    try:
        cfn.delete_stack(StackName=name)
        final = _await_stack(cfn, name, 300)
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] == "ValidationError" and "does not exist" in err["Message"]:
            return
        raise
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"deleting stack {name} ended {final}")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _expect_not_found(answer: tuple[str, str], fn: str, what: str) -> None:
    """``answer`` is the not-found refusal for the function's $LATEST, which holds no config."""
    code, message = answer
    assert code == "ResourceNotFoundException", f"{what} answered code {code!r}"
    tail = " doesn't have an EventInvokeConfig"
    assert message.startswith("The function ") and message.endswith(tail), (
        f"{what} answered message {message!r}"
    )
    subject = message[len("The function "):-len(tail)]
    assert subject.endswith(f":function:{fn}:$LATEST"), (
        f"{what} named {subject!r}, not the function's $LATEST"
    )


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """After a stack update moves an EventInvokeConfig to another qualifier, updating the config
    on the old qualifier is refused as not found and creates nothing, while the new one updates.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-eventinvokeconfig.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    stack = ctx.unique_name("sim2real-xsvc-eiqu-")

    ctx.on_cleanup(lambda: _drop_stack(cfn, stack))
    cfn.create_stack(StackName=stack, TemplateBody=_body("$LATEST"),
                     Capabilities=["CAPABILITY_IAM"], Tags=[{"Key": "sim2real", "Value": CHECK}])
    created = _await_stack(cfn, stack, 600)
    assert created == "CREATE_COMPLETE", f"stack create ended {created!r}"
    fn = cfn.describe_stack_resource(StackName=stack, LogicalResourceId="Fn")[
        "StackResourceDetail"]["PhysicalResourceId"]
    initial = lam.get_function_event_invoke_config(FunctionName=fn, Qualifier="$LATEST")
    assert initial.get("MaximumRetryAttempts") == 1, f"the $LATEST config read {initial!r}"

    cfn.update_stack(StackName=stack, TemplateBody=_body({"Fn::GetAtt": ["Published", "Version"]}),
                     Capabilities=["CAPABILITY_IAM"])
    updated = _await_stack(cfn, stack, 600)
    assert updated == "UPDATE_COMPLETE", f"stack update ended {updated!r}"

    got = _refusal(lambda: lam.update_function_event_invoke_config(
        FunctionName=fn, Qualifier="$LATEST", MaximumRetryAttempts=2))
    _expect_not_found(got, fn, "updating the replaced $LATEST config")
    still_absent = _refusal(lambda: lam.get_function_event_invoke_config(
        FunctionName=fn, Qualifier="$LATEST"))
    _expect_not_found(still_absent, fn, "reading $LATEST after the refused update")

    lam.update_function_event_invoke_config(FunctionName=fn, Qualifier="1", MaximumRetryAttempts=2)
    moved = lam.get_function_event_invoke_config(FunctionName=fn, Qualifier="1")
    assert moved.get("MaximumRetryAttempts") == 2, (
        f"the same update on version 1 did not stick; the config reads {moved!r}"
    )
    assert moved.get("FunctionArn") == f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}:1", (
        f"the version 1 config names FunctionArn {moved.get('FunctionArn')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
