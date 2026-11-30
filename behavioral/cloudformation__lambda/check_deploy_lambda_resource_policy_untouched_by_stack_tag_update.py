"""deploy-lambda-resource-policy-untouched-by-stack-tag-update."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-resource-policy-untouched-by-stack-tag-update"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_WAIT_S = 420.0
_SID = "SameAccountInvoke"
_BODY = "def handler(event, context):\n    return {'ok': True}\n"


def _template() -> str:
    """A function and a resource-based policy letting only this account invoke it."""
    fn_arn = {"Fn::GetAtt": ["Worker", "Arn"]}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"FunctionName": {"Type": "String"}},
        "Resources": {
            "WorkerRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                       "Principal": {"Service": "lambda.amazonaws.com"}}],
                    },
                },
            },
            "Worker": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": {"Ref": "FunctionName"},
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["WorkerRole", "Arn"]},
                    "Code": {"ZipFile": _BODY},
                },
            },
            "InvokeGrant": {
                "Type": "AWS::Lambda::ResourcePolicy",
                "Properties": {
                    "ResourceArn": fn_arn,
                    "PolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Sid": _SID,
                            "Effect": "Allow",
                            "Principal": {"AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
                            "Action": "lambda:InvokeFunction",
                            "Resource": fn_arn,
                        }],
                    },
                },
            },
        },
    })


def _stack_tags(stage: str) -> list:
    return [{"Key": "sim2real", "Value": CHECK}, {"Key": "stage", "Value": stage}]


def _poll(read, done, what: str, budget_s: float = _WAIT_S):
    """Call read() every 3 s until done(value); raise naming the last value past budget_s."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: still {value!r} after {budget_s:.0f}s")
        time.sleep(3)


def _state(cfn, stack: str) -> str:
    """The stack's status, or GONE when CloudFormation no longer knows the name."""
    try:
        return cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if exc.response["Error"].get("Message") == f"Stack with id {stack} does not exist":
            return "GONE"
        raise


def _idle(cfn, stack: str) -> str:
    return _poll(lambda: _state(cfn, stack), lambda s: not s.endswith("_IN_PROGRESS"),
                 f"stack {stack} idle")


def _tear_down(cfn, stack: str) -> None:
    """Delete the stack once it is idle and wait until it is gone; DELETE_FAILED raises."""
    if _idle(cfn, stack) in ("GONE", "DELETE_COMPLETE"):
        return
    cfn.delete_stack(StackName=stack)
    end = _poll(lambda: _state(cfn, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                f"stack {stack} deleted")
    if end != "GONE":
        raise AssertionError(f"stack {stack} ended {end} instead of being deleted")


def _policy(lam, fn: str) -> tuple:
    """(RevisionId, [(Sid, Action)]) of the function's resource-based policy."""
    got = lam.get_policy(FunctionName=fn)
    statements = json.loads(got["Policy"])["Statement"]
    return got["RevisionId"], sorted((s["Sid"], s["Action"]) for s in statements)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack-tag-only update retags the stack's Lambda function but never rewrites its
    AWS::Lambda::ResourcePolicy, which takes no tags: the policy keeps its revision and statements.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    fn = ctx.unique_name("sim2real-xsvc-rptag-")
    stack = ctx.unique_name("sim2real-xsvc-rptag-")

    cfn.create_stack(StackName=stack, TemplateBody=_template(),
                     Parameters=[{"ParameterKey": "FunctionName", "ParameterValue": fn}],
                     Capabilities=["CAPABILITY_IAM"], Tags=_stack_tags("first"))
    ctx.on_cleanup(lambda s=stack: _tear_down(cfn, s))
    made = _idle(cfn, stack)
    assert made == "CREATE_COMPLETE", f"the stack ended {made!r}, not CREATE_COMPLETE"

    fn_arn = lam.get_function(FunctionName=fn)["Configuration"]["FunctionArn"]
    before = _policy(lam, fn)
    assert before[1] == [(_SID, "lambda:InvokeFunction")], f"the deployed policy holds {before[1]!r}"
    first = lam.list_tags(Resource=fn_arn)["Tags"].get("stage")
    assert first == "first", f"the function must carry the stack tag stage=first; it has {first!r}"

    token = f"sim2real-{uuid.uuid4().hex}"
    cfn.update_stack(StackName=stack, UsePreviousTemplate=True,
                     Parameters=[{"ParameterKey": "FunctionName", "UsePreviousValue": True}],
                     Capabilities=["CAPABILITY_IAM"], Tags=_stack_tags("second"),
                     ClientRequestToken=token)
    updated = _idle(cfn, stack)
    assert updated == "UPDATE_COMPLETE", f"the tag-only update ended {updated!r}, not UPDATE_COMPLETE"

    second = _poll(lambda: lam.list_tags(Resource=fn_arn)["Tags"].get("stage"),
                   lambda v: v == "second", "function retagged stage=second", budget_s=60.0)
    assert second == "second", f"the function must be retagged stage=second; it has {second!r}"

    touched = {
        e["LogicalResourceId"]
        for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack)
        for e in page["StackEvents"] if e.get("ClientRequestToken") == token
    }
    assert "Worker" in touched and "InvokeGrant" not in touched, (
        f"the tag update must touch Worker and leave InvokeGrant alone; it touched {sorted(touched)!r}"
    )
    after = _policy(lam, fn)
    assert after == before, (
        f"the resource-based policy must be unchanged by a tag update; its (revision changed, "
        f"statements) are {(after[0] != before[0], after[1])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
