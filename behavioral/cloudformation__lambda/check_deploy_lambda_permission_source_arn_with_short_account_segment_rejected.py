"""deploy-lambda-permission-source-arn-with-short-account-segment-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-permission-source-arn-with-short-account-segment-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_SOURCE = "def handler(event, context):\n    return 'ok'\n"


def _grant(fn_name: str, source_arn: str) -> dict:
    return {"Type": "AWS::Lambda::Permission", "Properties": {
        "FunctionName": fn_name, "Action": "lambda:InvokeFunction",
        "Principal": "sns.amazonaws.com", "SourceArn": source_arn}}


def _base_template(fn_name: str, legal_arn: str) -> str:
    """Role, function and the grant whose SourceArn carries the 12-digit account."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    grant = _grant(fn_name, legal_arn)
    grant["DependsOn"] = "Target"
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "TargetRole": {"Type": "AWS::IAM::Role",
                           "Properties": {"AssumeRolePolicyDocument": trust}},
            "Target": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": fn_name, "Runtime": "python3.13", "Handler": "index.handler",
                "Role": {"Fn::GetAtt": ["TargetRole", "Arn"]}, "Code": {"ZipFile": _SOURCE}}},
            "TwelveDigitGrant": grant,
        },
    })


def _phase(cfn, stack_id: str) -> str:
    try:
        return cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError" and "does not exist" in str(exc):
            return "GONE"
        raise


def _await_idle(cfn, stack_id: str, budget_s: float = 600) -> str:
    end = time.monotonic() + budget_s
    while True:
        phase = _phase(cfn, stack_id)
        if not phase.endswith("_IN_PROGRESS"):
            return phase
        if time.monotonic() > end:
            raise AssertionError(f"stack stuck in {phase!r} for {budget_s}s")
        time.sleep(5)


def _tear_down(cfn, stack_id: str) -> None:
    """Delete the stack from whatever terminal state it reached; raise unless it is gone."""
    if _await_idle(cfn, stack_id) in ("GONE", "DELETE_COMPLETE"):
        return
    cfn.delete_stack(StackName=stack_id)
    phase = _await_idle(cfn, stack_id)
    if phase not in ("GONE", "DELETE_COMPLETE"):
        raise AssertionError(f"stack delete ended {phase!r}")


def _validation_errors(cfn, stack_id: str) -> list:
    """(logical id, type, validation, status, path) of every validation error on the stack."""
    found = []
    for page in cfn.get_paginator("describe_events").paginate(StackName=stack_id):
        for ev in page["OperationEvents"]:
            if ev.get("EventType") == "VALIDATION_ERROR":
                found.append((ev.get("LogicalResourceId"), ev.get("ResourceType"),
                              ev.get("ValidationName"), ev.get("ValidationStatus"),
                              ev.get("ValidationPath")))
    return found


def _source_arns(lam, fn_name: str) -> list:
    statements = json.loads(lam.get_policy(FunctionName=fn_name)["Policy"])["Statement"]
    return [s.get("Condition", {}).get("ArnLike", {}).get("AWS:SourceArn") for s in statements]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack whose AWS::Lambda::Permission SourceArn has an 11-digit account segment fails
    property validation and creates nothing; the 12-digit neighbour deploys and is the only grant."""
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    fn_name = ctx.unique_name("sim2real-xsvc-srcarn-fn-")
    topic = ctx.unique_name("sim2real-notices-")
    legal_arn = f"arn:aws:sns:{ctx.region}:{ctx.account}:{topic}"
    short_arn = f"arn:aws:sns:{ctx.region}:{ctx.account[:-1]}:{topic}"
    stack_tags = [{"Key": "sim2real", "Value": CHECK}]

    base_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-srcarn-base-"),
        TemplateBody=_base_template(fn_name, legal_arn),
        Capabilities=["CAPABILITY_IAM"], Tags=stack_tags,
    )["StackId"]
    ctx.on_cleanup(lambda sid=base_id: _tear_down(cfn, sid))
    phase = _await_idle(cfn, base_id)
    assert phase == "CREATE_COMPLETE", f"stack with the 12-digit grant ended {phase!r}"
    assert _source_arns(lam, fn_name) == [legal_arn], (
        "the 12-digit grant is not the function's single statement")

    bad_body = json.dumps({"AWSTemplateFormatVersion": "2010-09-09",
                           "Resources": {"ElevenDigitGrant": _grant(fn_name, short_arn)}})
    bad_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-srcarn-bad-"), TemplateBody=bad_body,
        DisableRollback=True, Tags=stack_tags,
    )["StackId"]
    ctx.on_cleanup(lambda sid=bad_id: _tear_down(cfn, sid))
    phase = _await_idle(cfn, bad_id)
    assert phase == "CREATE_FAILED", f"stack with the 11-digit grant ended {phase!r}"

    errors = _validation_errors(cfn, bad_id)
    assert errors == [("ElevenDigitGrant", "AWS::Lambda::Permission", "PROPERTY_VALIDATION",
                       "FAILED", "/Resources/ElevenDigitGrant/Properties/SourceArn")], (
        f"validation errors {errors!r}, expected one property failure on SourceArn")
    made = cfn.describe_stack_resources(StackName=bad_id)["StackResources"]
    assert made == [], f"the refused stack still created {[r['LogicalResourceId'] for r in made]!r}"
    arns = _source_arns(lam, fn_name)
    assert arns == [legal_arn], (
        f"after the refusal the function holds {len(arns)} grant(s); the 11-digit one leaked in"
        if short_arn in arns else f"after the refusal the grants changed to {len(arns)} entries")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
