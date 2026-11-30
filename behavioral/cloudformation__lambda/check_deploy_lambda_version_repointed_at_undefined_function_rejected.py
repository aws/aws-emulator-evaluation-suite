"""deploy-lambda-version-repointed-at-undefined-function-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-version-repointed-at-undefined-function-rejected"
GROUP = "cloudformation"
SERVICES = ["cloudformation", "lambda"]

_GHOST = "FnMissing"


def _source(label: str) -> str:
    return f"def go(event, context):\n    return {{'label': '{label}'}}\n"


def _doc(first: str, second: str, version_ref: str, tag: str) -> str:
    """Two functions under one role, and a Version of the function named by ``version_ref``."""

    def function(name: str, label: str) -> dict:
        return {"Type": "AWS::Lambda::Function", "Properties": {
            "FunctionName": name, "Runtime": "python3.12", "Handler": "index.go",
            "Role": {"Fn::GetAtt": ["Runner", "Arn"]}, "Timeout": 10,
            "Code": {"ZipFile": _source(label)},
            "Tags": [{"Key": "sim2real", "Value": tag}]}}

    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Runner": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]},
                "Tags": [{"Key": "sim2real", "Value": tag}]}},
            "One": function(first, "one"),
            "Two": function(second, "two"),
            "Pinned": {"Type": "AWS::Lambda::Version",
                       "Properties": {"FunctionName": {"Ref": version_ref}}},
        },
    })


def _safe(action, gone: str):
    """Teardown wrapper: ``gone`` means already deleted, any other error is raised."""

    def inner() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != gone:
                raise

    return inner


def _drop_stack(cfn, name: str) -> None:
    cfn.delete_stack(StackName=name)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _purge_logs(logs, group: str, *, settled: int = 2, every_s: float = 3.0,
                within_s: float = 60.0) -> None:
    """Delete ``group`` until ``settled`` reads in a row no longer list it."""
    cutoff = time.monotonic() + within_s
    run_len = 0
    while run_len < settled:
        seen = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in seen):
            run_len = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            run_len += 1
        if run_len < settled:
            if time.monotonic() > cutoff:
                raise AssertionError(f"{group} was recreated for {within_s}s")
            time.sleep(every_s)


def _fails_with(fn) -> tuple[str, str]:
    """(code, message) for the refusal; an accepted call raises AssertionError."""
    try:
        r = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but returned {r!r}")


def _change_set_names(cfn, stack: str) -> list[str]:
    names, token = [], None
    while True:
        page = cfn.list_change_sets(StackName=stack, **({"NextToken": token} if token else {}))
        names += [s["ChangeSetName"] for s in page["Summaries"]]
        token = page.get("NextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes",
      "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A change set repointing an AWS::Lambda::Version at an undefined resource is refused, creating
    no change set and leaving the deployed version serving; repointing it at a defined function works.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    stack = ctx.unique_name("sim2real-xsvc-verghost-")
    first = ctx.unique_name("sim2real-xsvc-vg1-")
    second = ctx.unique_name("sim2real-xsvc-vg2-")

    ctx.on_cleanup(lambda: _purge_logs(logs, f"/aws/lambda/{first}"))
    ctx.on_cleanup(_safe(lambda: _drop_stack(cfn, stack), "ValidationError"))
    cfn.create_stack(StackName=stack, TemplateBody=_doc(first, second, "One", CHECK),
                     Capabilities=["CAPABILITY_IAM"], Tags=[{"Key": "sim2real", "Value": CHECK}])
    cfn.get_waiter("stack_create_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    pinned = cfn.describe_stack_resource(StackName=stack, LogicalResourceId="Pinned")[
        "StackResourceDetail"]["PhysicalResourceId"]
    served = json.loads(lam.invoke(FunctionName=pinned, Payload=b"{}")["Payload"].read())
    assert served == {"label": "one"}, f"the deployed version returned {served!r}"

    bad_set = "sim2real-ghost"
    got = _fails_with(lambda: cfn.create_change_set(
        StackName=stack, ChangeSetName=bad_set, ChangeSetType="UPDATE",
        TemplateBody=_doc(first, second, _GHOST, CHECK), Capabilities=["CAPABILITY_IAM"]))
    assert got == (
        "ValidationError",
        f"Template format error: Unresolved resource dependencies [{_GHOST}] in the Resources "
        "block of the template",
    ), f"repointing the version at an undefined resource was refused with {got!r}"

    assert bad_set not in _change_set_names(cfn, stack), "the refused change set was created"
    status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
    assert status == "CREATE_COMPLETE", f"after the refusal the stack is {status!r}"
    again = json.loads(lam.invoke(FunctionName=pinned, Payload=b"{}")["Payload"].read())
    assert again == {"label": "one"}, f"after the refusal the version returned {again!r}"

    good_set = "sim2real-two"
    cfn.create_change_set(StackName=stack, ChangeSetName=good_set, ChangeSetType="UPDATE",
                          TemplateBody=_doc(first, second, "Two", CHECK),
                          Capabilities=["CAPABILITY_IAM"])
    cfn.get_waiter("change_set_create_complete").wait(
        StackName=stack, ChangeSetName=good_set, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    planned = {c["ResourceChange"]["LogicalResourceId"]
               for c in cfn.describe_change_set(StackName=stack, ChangeSetName=good_set)["Changes"]}
    assert planned == {"Pinned"}, f"the legal repoint plans changes to {sorted(planned)!r}"
    assert good_set in _change_set_names(cfn, stack), "the legal change set is not listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
