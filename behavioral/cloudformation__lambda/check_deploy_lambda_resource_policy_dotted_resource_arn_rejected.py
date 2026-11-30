"""deploy-lambda-resource-policy-dotted-resource-arn-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-resource-policy-dotted-resource-arn-rejected"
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


def _template(fn_name, resource_arn):
    """A zip function and a resource policy, addressed by ``resource_arn``, granting this account
    InvokeFunction on it.
    """
    return {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Runner": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]}}},
            "Probe": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": fn_name, "Runtime": "python3.13", "Handler": "index.handler",
                "Role": {"Fn::GetAtt": ["Runner", "Arn"]}, "Code": {"ZipFile": _SOURCE}}},
            "Grant": {"Type": "AWS::Lambda::ResourcePolicy", "DependsOn": "Probe", "Properties": {
                "ResourceArn": resource_arn,
                "PolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Sid": "OwnAccountInvoke", "Effect": "Allow",
                    "Principal": {"AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
                    "Action": "lambda:InvokeFunction",
                    "Resource": {"Fn::GetAtt": ["Probe", "Arn"]}}]}}},
        },
    }


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Lambda ResourcePolicy whose ResourceArn holds a dot matches no allowed function form, so the
    stack fails schema validation and creates nothing; the function's ARN attaches the policy.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    bad_fn = ctx.unique_name("sim2real-xsvc-rpbad-")
    bad_id = _deploy(ctx, cfn, ctx.unique_name("sim2real-xsvc-rpbad-st-"),
                     _template(bad_fn, f"{bad_fn}.live"))
    status = _settle(cfn, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"dotted ResourceArn stack ended {status!r}"
    failures = _schema_failures(cfn, bad_id)
    # One failed row per anyOf branch: neither the function nor the web-function form matches.
    want = [("Grant", "/Resources/Grant/Properties/ResourceArn", "PROPERTY_VALIDATION",
             "FAILED", "FAIL")] * 2
    assert failures == want, f"validation events {failures!r}, expected {want!r}"
    created = cfn.describe_stack_resources(StackName=bad_id)["StackResources"]
    assert created == [], f"a stack failing validation created resources: {created!r}"
    partition = bad_id.split(":")[1]
    bad_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{bad_fn}"
    got = _refusal(lambda: lam.get_function(FunctionName=bad_fn))
    assert got == ("ResourceNotFoundException", f"Function not found: {bad_arn}"), (
        f"GetFunction on the never-created function gave {got!r}")

    good_fn = ctx.unique_name("sim2real-xsvc-rpok-")
    good_id = _deploy(ctx, cfn, ctx.unique_name("sim2real-xsvc-rpok-st-"),
                      _template(good_fn, {"Fn::GetAtt": ["Probe", "Arn"]}))
    status = _settle(cfn, good_id)
    assert status == "CREATE_COMPLETE", f"function-ARN control stack ended {status!r}"
    good_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{good_fn}"
    statements = json.loads(lam.get_policy(FunctionName=good_fn)["Policy"])["Statement"]
    seen = [(s.get("Sid"), s.get("Effect"), s.get("Principal"), s.get("Action"), s.get("Resource"))
            for s in statements]
    root = f"arn:{partition}:iam::{ctx.account}:root"
    want_rows = [("OwnAccountInvoke", "Allow", {"AWS": root}, "lambda:InvokeFunction", good_arn)]
    assert seen == want_rows, (
        f"GetPolicy statements {len(seen)}: {[r[0] for r in seen]!r}, "
        f"effects/actions {[(r[1], r[3]) for r in seen]!r}; expected one OwnAccountInvoke Allow "
        f"InvokeFunction on the control function from this account's root")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
