"""deploy-lambda-function-dead-letter-target-not-an-arn-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-function-dead-letter-target-not-an-arn-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_SETTLED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})
def _settle(cfn, stack_id, accept=_SETTLED, budget_s=420.0):
    """Status of ``stack_id`` once it reaches one in ``accept``; raises when the budget runs out."""
    give_up = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in accept:
            return status
        if time.monotonic() > give_up:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(3)


def _drop_stack(cfn, holder):
    """Delete the stack recorded in ``holder`` and wait for DELETE_COMPLETE; anything else raises."""
    stack_id = holder.get("id")
    if stack_id is None:
        return
    _settle(cfn, stack_id)
    cfn.delete_stack(StackName=stack_id)
    final = _settle(cfn, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"}, 600.0)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _deploy(ctx, cfn, name, body):
    """CreateStack ``body`` as ``name`` with its delete registered first; returns the StackId."""
    holder = {}
    ctx.on_cleanup(lambda h=holder: _drop_stack(cfn, h))
    holder["id"] = cfn.create_stack(
        StackName=name, TemplateBody=json.dumps(body), Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": name}],
    )["StackId"]
    return holder["id"]


def _schema_failures(cfn, stack_id):
    """(logical id, path, validation name, status, failure mode) of each VALIDATION_ERROR event."""
    rows, token = [], None
    while True:
        kw = {"StackName": stack_id, **({"NextToken": token} if token else {})}
        page = cfn.describe_events(**kw)
        rows += [
            (e.get("LogicalResourceId"), e.get("ValidationPath"), e.get("ValidationName"),
             e.get("ValidationStatus"), e.get("ValidationFailureMode"))
            for e in page["OperationEvents"] if e.get("EventType") == "VALIDATION_ERROR"
        ]
        token = page.get("NextToken")
        if not token:
            return sorted(rows)


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


_SOURCE = "def handler(event, context):\n    return {'seen': event.get('word')}\n"


def _template(fn_name, target):
    """A queue, a role allowed to send to it, and a zip function whose dead-letter target is
    ``target``; the queue's ARN is an output.
    """
    return {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Parking": {"Type": "AWS::SQS::Queue", "Properties": {}},
            "Runner": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]},
                "Policies": [{"PolicyName": "park-failed-events", "PolicyDocument": {
                    "Version": "2012-10-17", "Statement": [{
                        "Effect": "Allow", "Action": "sqs:SendMessage",
                        "Resource": {"Fn::GetAtt": ["Parking", "Arn"]}}]}}]}},
            "Probe": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": fn_name, "Runtime": "python3.13", "Handler": "index.handler",
                "Role": {"Fn::GetAtt": ["Runner", "Arn"]}, "Code": {"ZipFile": _SOURCE},
                "DeadLetterConfig": {"TargetArn": target}}},
        },
        "Outputs": {"ParkingArn": {"Value": {"Fn::GetAtt": ["Parking", "Arn"]}}},
    }


def _decisive(cfn, stack_id):
    """(logical id, status) of every settled resource event, oldest first."""
    rows, token = [], None
    while True:
        page = cfn.describe_stack_events(StackName=stack_id, **({"NextToken": token} if token else {}))
        rows += [(e["LogicalResourceId"], e["ResourceStatus"]) for e in page["StackEvents"]
                 if not e["ResourceStatus"].endswith("_IN_PROGRESS")]
        token = page.get("NextToken")
        if not token:
            return rows[::-1]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A dead-letter TargetArn that is not an ARN passes template validation, then the function's
    create is refused and the rollback removes its queue and role; a queue ARN deploys and reads back.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    bad_fn = ctx.unique_name("sim2real-xsvc-dlqbad-")
    bad_id = _deploy(ctx, cfn, ctx.unique_name("sim2real-xsvc-dlqbad-st-"),
                     _template(bad_fn, "sim2real-parking-queue"))
    status = _settle(cfn, bad_id)
    rows = _decisive(cfn, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"non-ARN target stack ended {status!r}: {rows!r}"
    failures = _schema_failures(cfn, bad_id)
    assert failures == [], f"the template's schema check flagged {failures!r}, expected nothing"
    stack_name = cfn.describe_stacks(StackName=bad_id)["Stacks"][0]["StackName"]
    want_rows = [("Parking", "CREATE_COMPLETE"), ("Runner", "CREATE_COMPLETE"),
                 ("Probe", "CREATE_FAILED"), ("Probe", "DELETE_COMPLETE"),
                 ("Runner", "DELETE_COMPLETE"), ("Parking", "DELETE_COMPLETE"),
                 (stack_name, "ROLLBACK_COMPLETE")]
    assert rows == want_rows, f"settled stack events {rows!r}, expected {want_rows!r}"
    partition = bad_id.split(":")[1]
    bad_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{bad_fn}"
    got = _refusal(lambda: lam.get_function(FunctionName=bad_fn))
    assert got == ("ResourceNotFoundException", f"Function not found: {bad_arn}"), (
        f"GetFunction on the refused function gave {got!r}")

    good_fn = ctx.unique_name("sim2real-xsvc-dlqok-")
    good_id = _deploy(ctx, cfn, ctx.unique_name("sim2real-xsvc-dlqok-st-"),
                      _template(good_fn, {"Fn::GetAtt": ["Parking", "Arn"]}))
    status = _settle(cfn, good_id)
    assert status == "CREATE_COMPLETE", f"queue-ARN control stack ended {status!r}"
    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cfn.describe_stacks(StackName=good_id)["Stacks"][0]["Outputs"]}
    queue_arn = outputs["ParkingArn"]
    assert queue_arn.startswith(f"arn:{partition}:sqs:{ctx.region}:{ctx.account}:"), (
        f"queue output is not this account's SQS ARN in {ctx.region}: shape {queue_arn.split(':')[:3]!r}")
    target = lam.get_function_configuration(FunctionName=good_fn).get("DeadLetterConfig", {})
    assert target == {"TargetArn": queue_arn}, (
        f"control DeadLetterConfig {target!r}, expected the stack's queue ARN")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
