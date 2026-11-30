"""deploy-url-invoke-mode-outside-enum-change-set-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-url-invoke-mode-outside-enum-change-set-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_WAIT_S = 360.0
_MARK = [{"Key": "sim2real", "Value": CHECK}]
_NOT_IN_ENUM = "STREAMED"


def _body(fn_name: str, mode: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "UrlRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Effect": "Allow",
                            "Principal": {"Service": "lambda.amazonaws.com"},
                            "Action": "sts:AssumeRole",
                        }],
                    },
                    "Tags": _MARK,
                },
            },
            "UrlTarget": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": fn_name,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["UrlRole", "Arn"]},
                    "Code": {"ZipFile": "def handler(event, context):\n    return {'statusCode': 204}\n"},
                    "Tags": _MARK,
                },
            },
            "Endpoint": {
                "Type": "AWS::Lambda::Url",
                "Properties": {
                    "TargetFunctionArn": {"Fn::GetAtt": ["UrlTarget", "Arn"]},
                    "AuthType": "AWS_IAM",
                    "InvokeMode": mode,
                },
            },
        },
    })


def _failure(call):
    """(code, message) of the refusal; an accepted call is a failure of its own."""
    try:
        ok = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {ok!r}")


def _stack_rest(cfn, sid: str) -> dict:
    limit = time.monotonic() + _WAIT_S
    while True:
        cur = cfn.describe_stacks(StackName=sid)["Stacks"][0]
        if not cur["StackStatus"].endswith("_IN_PROGRESS"):
            return cur
        if time.monotonic() > limit:
            raise AssertionError(f"stack held {cur['StackStatus']!r} past {_WAIT_S}s")
        time.sleep(3)


def _change_set_rest(cfn, cs_id: str) -> dict:
    limit = time.monotonic() + _WAIT_S
    while True:
        cur = cfn.describe_change_set(ChangeSetName=cs_id)
        if cur["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            return cur
        if time.monotonic() > limit:
            raise AssertionError(f"change set held {cur['Status']!r} past {_WAIT_S}s")
        time.sleep(2)


def _drop_change_set(cfn, cs_id: str) -> None:
    """Delete a change set that was never executed; an executed one goes with its stack."""
    try:
        state = cfn.describe_change_set(ChangeSetName=cs_id)["ExecutionStatus"]
        if state == "EXECUTE_COMPLETE":
            return
        cfn.delete_change_set(ChangeSetName=cs_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ChangeSetNotFound":
            raise


def _drop_stack(cfn, slot: dict) -> None:
    """Delete the stack and wait; a terminal status other than DELETE_COMPLETE raises."""
    sid = slot.get("sid")
    if not sid:
        return
    if cfn.describe_stacks(StackName=sid)["Stacks"][0]["StackStatus"] == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=sid)
    end = _stack_rest(cfn, sid)
    if end["StackStatus"] != "DELETE_COMPLETE":
        raise AssertionError(f"delete ended {end['StackStatus']!r}: {end.get('StackStatusReason')!r}")


def _url(lam, fn_name: str) -> dict:
    return lam.get_function_url_config(FunctionName=fn_name)


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:deploy",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """AWS::Lambda::Url InvokeMode takes only BUFFERED or RESPONSE_STREAM: another value fails the
    change set before anything changes, and the live URL switches between the two legal modes.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    fn_name = ctx.unique_name("sim2real-xsvc-urlmode-")
    stack_name = ctx.unique_name("sim2real-xsvc-urlmodestk-")
    slot: dict = {}

    ctx.on_cleanup(lambda: _drop_stack(cfn, slot))
    slot["sid"] = cfn.create_stack(
        StackName=stack_name, TemplateBody=_body(fn_name, "RESPONSE_STREAM"),
        Capabilities=["CAPABILITY_IAM"], Tags=_MARK,
    )["StackId"]
    made = _stack_rest(cfn, slot["sid"])
    assert made["StackStatus"] == "CREATE_COMPLETE", f"create ended {made['StackStatus']!r}: {made.get('StackStatusReason')!r}"
    live = _url(lam, fn_name)
    assert (live["InvokeMode"], live["AuthType"]) == ("RESPONSE_STREAM", "AWS_IAM"), (
        f"the deployed URL reads back as {live['InvokeMode']!r}/{live['AuthType']!r}"
    )
    address = live["FunctionUrl"]

    bad_id = cfn.create_change_set(
        StackName=slot["sid"], ChangeSetName=ctx.unique_name("sim2real-badmode-"),
        TemplateBody=_body(fn_name, _NOT_IN_ENUM), Capabilities=["CAPABILITY_IAM"],
        ChangeSetType="UPDATE",
    )["Id"]
    ctx.on_cleanup(lambda: _drop_change_set(cfn, bad_id))
    bad = _change_set_rest(cfn, bad_id)
    assert (bad["Status"], bad["ExecutionStatus"]) == ("FAILED", "UNAVAILABLE"), (
        f"an InvokeMode of {_NOT_IN_ENUM!r} left the change set {bad['Status']!r}/{bad['ExecutionStatus']!r}: "
        f"{bad.get('StatusReason')!r}"
    )
    # The reason's prose varies; the bracketed list names the validations that failed.
    named = re.findall(r"\[([^\]]*)\]", bad.get("StatusReason") or "")
    assert named == ["AWS::EarlyValidation::PropertyValidation"], (
        f"the failed change set names validations {named!r} in {bad.get('StatusReason')!r}"
    )
    refused = _failure(lambda: cfn.execute_change_set(ChangeSetName=bad_id))
    assert refused == (
        "InvalidChangeSetStatus",
        f"ChangeSet [{bad_id}] cannot be executed in its current status of [FAILED]",
    ), f"executing the failed change set answered {refused!r}"
    still = _url(lam, fn_name)
    assert still["InvokeMode"] == "RESPONSE_STREAM", f"the refused mode changed the URL to {still['InvokeMode']!r}"
    held = cfn.describe_stacks(StackName=slot["sid"])["Stacks"][0]["StackStatus"]
    assert held == "CREATE_COMPLETE", f"the failed change set moved the stack to {held!r}"

    good_id = cfn.create_change_set(
        StackName=slot["sid"], ChangeSetName=ctx.unique_name("sim2real-goodmode-"),
        TemplateBody=_body(fn_name, "BUFFERED"), Capabilities=["CAPABILITY_IAM"],
        ChangeSetType="UPDATE",
    )["Id"]
    ctx.on_cleanup(lambda: _drop_change_set(cfn, good_id))
    good = _change_set_rest(cfn, good_id)
    assert good["Status"] == "CREATE_COMPLETE", f"the BUFFERED change set ended {good['Status']!r}: {good.get('StatusReason')!r}"
    touched = sorted(c["ResourceChange"]["LogicalResourceId"] for c in good["Changes"])
    assert touched == ["Endpoint"], f"switching modes should touch only the URL, the change set lists {touched!r}"
    cfn.execute_change_set(ChangeSetName=good_id)
    upd = _stack_rest(cfn, slot["sid"])
    assert upd["StackStatus"] == "UPDATE_COMPLETE", f"update ended {upd['StackStatus']!r}: {upd.get('StackStatusReason')!r}"
    now = _url(lam, fn_name)
    assert now["InvokeMode"] == "BUFFERED", f"after the update the URL reads {now['InvokeMode']!r}"
    assert now["FunctionUrl"] == address, "the mode change replaced the URL instead of updating it in place"

    cfn.delete_stack(StackName=slot["sid"])
    end = _stack_rest(cfn, slot["sid"])
    assert end["StackStatus"] == "DELETE_COMPLETE", f"delete ended {end['StackStatus']!r}"
    gone = _failure(lambda: lam.get_function_url_config(FunctionName=fn_name))
    assert gone == ("ResourceNotFoundException", "The resource you requested does not exist."), (
        f"GetFunctionUrlConfig after the stack delete answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
