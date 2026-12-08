"""deploy-lambda-eventinvokeconfig-tags-property-rejected-untagged-twin-in-tagged-stack-deploys."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-eventinvokeconfig-tags-property-rejected-untagged-twin-in-tagged-stack-deploys"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_CODE = "def handler(event, context):\n    return None\n"
_RETRIES = 1
_MAX_AGE_S = 300


def _resting(cf, stack_id: str, budget_s: float = 600.0) -> str:
    """The stack status once it no longer ends in _IN_PROGRESS."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack is still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _discard(cf, stack_id: str) -> None:
    """Delete the stack and wait until it is DELETE_COMPLETE, raising on any other end."""
    if cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"] == "DELETE_COMPLETE":
        return
    cf.delete_stack(StackName=stack_id)
    final = _resting(cf, stack_id)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _propose(ctx, cf, name: str, body: str) -> tuple:
    """(stack id, change set id, final change set) for a CREATE change set of ``body``."""
    resp = cf.create_change_set(StackName=name, ChangeSetName="sim2real-eic",
                                ChangeSetType="CREATE", TemplateBody=body,
                                Capabilities=["CAPABILITY_IAM"],
                                Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _discard(cf, resp["StackId"]))
    deadline = time.monotonic() + 240
    while True:
        cs = cf.describe_change_set(ChangeSetName=resp["Id"])
        if cs["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            return resp["StackId"], resp["Id"], cs
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r} after 240s")
        time.sleep(2)


def _validation(cf, change_set_id: str) -> list:
    """Sorted (logical id, validation, status, mode, path) of each VALIDATION_ERROR event."""
    out, token = [], None
    while True:
        args = {"ChangeSetName": change_set_id}
        if token:
            args["NextToken"] = token
        page = cf.describe_events(**args)
        for ev in page.get("OperationEvents", []):
            if ev.get("EventType") == "VALIDATION_ERROR":
                out.append((ev.get("LogicalResourceId"), ev.get("ValidationName"),
                            ev.get("ValidationStatus"), ev.get("ValidationFailureMode"),
                            ev.get("ValidationPath")))
        token = page.get("NextToken")
        if not token:
            return sorted(out)


def _rejection(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a normal return fails the check."""
    try:
        value = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to fail and returned {value!r}")


def _stack_body(fn_name: str, config_tags: list | None) -> str:
    """A function with an async invoke config on $LATEST; ``config_tags`` tags the config."""
    retry = {"FunctionName": {"Ref": "Target"}, "Qualifier": "$LATEST",
             "MaximumRetryAttempts": _RETRIES, "MaximumEventAgeInSeconds": _MAX_AGE_S}
    if config_tags is not None:
        retry["Tags"] = config_tags
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Runner": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]}}},
            "Target": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": fn_name, "Runtime": "python3.13", "Handler": "index.handler",
                "Role": {"Fn::GetAtt": ["Runner", "Arn"]}, "Code": {"ZipFile": _CODE}}},
            "AsyncPolicy": {"Type": "AWS::Lambda::EventInvokeConfig", "Properties": retry},
        },
    })


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AWS::Lambda::EventInvokeConfig takes no tags: a Tags property fails change-set validation,
    while the untagged config deploys in a tagged stack and Lambda reads back its settings.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-eventinvokeconfig.html
    """
    cf = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    prefix = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:"
    root = ctx.unique_name("sim2real-xsvc-eictag-")

    # break one thing: a Tags list on the invoke config
    bad_fn = f"{root}-tagged"
    bad_stack, bad_set, bad_cs = _propose(
        ctx, cf, f"{root}-tagged", _stack_body(bad_fn, [{"Key": "sim2real", "Value": CHECK}]))
    assert (bad_cs["Status"], bad_cs["ExecutionStatus"]) == ("FAILED", "UNAVAILABLE"), (
        f"a tagged invoke config left the change set "
        f"{(bad_cs['Status'], bad_cs['ExecutionStatus'])!r}")
    rows = _validation(cf, bad_set)
    want_rows = [("AsyncPolicy", "PROPERTY_VALIDATION", "FAILED", "FAIL",
                  "/Resources/AsyncPolicy/Properties/Tags")]
    assert rows == want_rows, f"validation events {rows!r}, expected {want_rows!r}"
    code, message = _rejection(lambda: cf.execute_change_set(ChangeSetName=bad_set))
    tail = "] cannot be executed in its current status of [FAILED]"
    assert (code == "InvalidChangeSetStatus" and message.startswith("ChangeSet [arn:")
            and message.endswith(tail)), (
        f"executing the failed change set was refused with {code!r}; message names the change "
        f"set ARN: {message.startswith('ChangeSet [arn:')!r}, closes as expected: "
        f"{message.endswith(tail)!r}")
    code, message = _rejection(lambda: lam.get_function_event_invoke_config(
        FunctionName=bad_fn, Qualifier="$LATEST"))
    tail = "-tagged:$LATEST doesn't have an EventInvokeConfig"
    assert (code == "ResourceNotFoundException" and message.startswith("The function arn:")
            and message.endswith(tail)), (
        f"the refused stack's invoke config answered {code!r}; message names the function "
        f"ARN: {message.startswith('The function arn:')!r}, closes as expected: "
        f"{message.endswith(tail)!r}")
    code, message = _rejection(lambda: lam.get_function(FunctionName=bad_fn))
    assert (code == "ResourceNotFoundException"
            and message.startswith("Function not found: arn:") and message.endswith("-tagged")), (
        f"the refused stack's function answered {code!r}; message names the function ARN: "
        f"{message.startswith('Function not found: arn:')!r}, ends in its name: "
        f"{message.endswith('-tagged')!r}")

    # the legal neighbour: no Tags on the config, tags on the stack instead
    ok_fn = f"{root}-untagged"
    ok_stack, ok_set, ok_cs = _propose(ctx, cf, f"{root}-plain", _stack_body(ok_fn, None))
    assert ok_cs["Status"] == "CREATE_COMPLETE", f"the untagged change set is {ok_cs['Status']!r}"
    assert _validation(cf, ok_set) == [], "the untagged invoke config raised validation events"
    cf.execute_change_set(ChangeSetName=ok_set)
    final = _resting(cf, ok_stack)
    assert final == "CREATE_COMPLETE", f"the untagged stack ended {final!r}"
    config = lam.get_function_event_invoke_config(FunctionName=ok_fn, Qualifier="$LATEST")
    seen = (config["FunctionArn"], config["MaximumRetryAttempts"],
            config["MaximumEventAgeInSeconds"])
    assert seen == (f"{prefix}{ok_fn}:$LATEST", _RETRIES, _MAX_AGE_S), (
        f"Lambda reads the deployed config as retries {seen[1]!r}, max age {seen[2]!r}, "
        f"on the expected function: {seen[0] == f'{prefix}{ok_fn}:$LATEST'!r}")
    fn_tags = lam.list_tags(Resource=f"{prefix}{ok_fn}")["Tags"]
    assert (fn_tags.get("sim2real"), fn_tags.get("aws:cloudformation:logical-id")) == (
        CHECK, "Target"), f"the taggable function in the same stack carries {fn_tags!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
