"""deploy-lambda-code-signing-config-arn-set-in-template-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-code-signing-config-arn-set-in-template-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_LABEL = {"Key": "sim2real", "Value": CHECK}
_HANDLER = "def handler(event, context):\n    return {'signed_by': 'warn-mode', 'echo': event}\n"


def _stack_body(fn_name: str, arn_override: bool) -> str:
    """A Warn-mode signing config bound to a function through GetAtt of the config's ARN.

    ``arn_override`` also writes the config's read-only CodeSigningConfigArn property.
    """
    signing = {
        "AllowedPublishers": {"SigningProfileVersionArns": [{"Fn::Sub": (
            "arn:${AWS::Partition}:signer:${AWS::Region}:${AWS::AccountId}"
            ":/signing-profiles/sim2realcscarn/0a1b2c3d4e")}]},
        "CodeSigningPolicies": {"UntrustedArtifactOnDeployment": "Warn"},
        "Description": fn_name,
        "Tags": [_LABEL],
    }
    if arn_override:
        signing["CodeSigningConfigArn"] = {"Fn::Sub": (
            "arn:${AWS::Partition}:lambda:${AWS::Region}:${AWS::AccountId}"
            ":code-signing-config:csc-0a1b2c3d4e5f6a7b8")}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Signer": {"Type": "AWS::Lambda::CodeSigningConfig", "Properties": signing},
            # The role waits for the config, so a refused config is the stack's only failure.
            "Exec": {"Type": "AWS::IAM::Role", "DependsOn": "Signer", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]},
                "Tags": [_LABEL]}},
            "Worker": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": fn_name, "Runtime": "python3.13", "Handler": "index.handler",
                "Role": {"Fn::GetAtt": ["Exec", "Arn"]}, "Code": {"ZipFile": _HANDLER},
                "CodeSigningConfigArn": {"Fn::GetAtt": ["Signer", "CodeSigningConfigArn"]},
                "Timeout": 10, "Tags": [_LABEL]}},
        },
        "Outputs": {"SignerArn": {"Value": {"Fn::GetAtt": ["Signer", "CodeSigningConfigArn"]}}},
    })


def _rest(cfn, stack_id: str, budget_s: float = 420.0) -> dict:
    """describe_stacks of ``stack_id`` once no operation is in progress."""
    stop = time.monotonic() + budget_s
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > stop:
            raise AssertionError(f"stack at {stack['StackStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _tear_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    final = _rest(cfn, stack_id)["StackStatus"]
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack teardown ended {final!r}")


def _create_failures(cfn, stack_id: str) -> dict:
    """Logical id -> reason for every resource of the stack that failed to create."""
    out = {}
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        for ev in page["StackEvents"]:
            if ev["ResourceStatus"] == "CREATE_FAILED" and ev["LogicalResourceId"] != (
                    ev["StackName"]):
                out[ev["LogicalResourceId"]] = ev.get("ResourceStatusReason") or ""
    return out


def _signers_for(lam, description: str) -> list:
    return [c["CodeSigningConfigArn"]
            for page in lam.get_paginator("list_code_signing_configs").paginate()
            for c in page["CodeSigningConfigs"] if c.get("Description") == description]


def _purge_signers(lam, description: str) -> None:
    """Delete configs carrying this check's description that a failed stack may have left."""
    for arn in _signers_for(lam, description):
        try:
            lam.delete_code_signing_config(CodeSigningConfigArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise


def _purge_logs(logs, group: str, budget_s: float = 120.0) -> None:
    """Delete ``group`` until three reads in a row find it gone; raises past the budget."""
    stop = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        present = any(g["logGroupName"] == group for g in
                      logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"])
        if not present:
            clean += 1
        else:
            clean = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        if clean < 3:
            if time.monotonic() > stop:
                raise AssertionError(f"log group {group} kept returning for {budget_s:.0f}s")
            time.sleep(2)


def _lambda_error(fn) -> tuple:
    """(code, message) ``fn`` is refused with; success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected Lambda to refuse, it answered {answer!r}")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:deploy",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """CodeSigningConfigArn of AWS::Lambda::CodeSigningConfig is read-only: a stack writing it
    rolls back with no config or function, while its GetAtt binds the function it deploys.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-codesigningconfig.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    # Control: the config's GetAtt ARN is what Lambda binds the function to.
    ok_fn = ctx.unique_name("sim2real-xsvc-cscarn-ok-")
    ctx.on_cleanup(lambda: _purge_signers(lam, ok_fn))
    ctx.on_cleanup(lambda: _purge_logs(logs, f"/aws/lambda/{ok_fn}"))
    ok = cfn.create_stack(StackName=ok_fn, TemplateBody=_stack_body(ok_fn, False),
                          Capabilities=["CAPABILITY_IAM"], Tags=[_LABEL])["StackId"]
    ctx.on_cleanup(lambda sid=ok: _tear_stack(cfn, sid))
    stack = _rest(cfn, ok)
    assert stack["StackStatus"] == "CREATE_COMPLETE", (
        f"the control stack ended {stack['StackStatus']!r}: {_create_failures(cfn, ok)!r}")
    signer_arn = {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}["SignerArn"]
    bound = lam.get_function_code_signing_config(FunctionName=ok_fn)["CodeSigningConfigArn"]
    assert bound == signer_arn, "the function is bound to a config other than the GetAtt ARN"
    policy = lam.get_code_signing_config(CodeSigningConfigArn=signer_arn)["CodeSigningConfig"][
        "CodeSigningPolicies"]
    assert policy == {"UntrustedArtifactOnDeployment": "Warn"}, f"config policies {policy!r}"
    reply = lam.invoke(FunctionName=ok_fn, Payload=json.dumps({"n": 7}).encode())
    body = json.loads(reply["Payload"].read())
    assert "FunctionError" not in reply and body == {"signed_by": "warn-mode", "echo": {"n": 7}}, (
        f"the bound function answered {body!r}")

    # Break one thing: the same stack also writes the config's ARN.
    bad_fn = ctx.unique_name("sim2real-xsvc-cscarn-bad-")
    ctx.on_cleanup(lambda: _purge_signers(lam, bad_fn))
    bad = cfn.create_stack(StackName=bad_fn, TemplateBody=_stack_body(bad_fn, True),
                           Capabilities=["CAPABILITY_IAM"], Tags=[_LABEL])["StackId"]
    ctx.on_cleanup(lambda sid=bad: _tear_stack(cfn, sid))
    final = _rest(cfn, bad)["StackStatus"]
    assert final == "ROLLBACK_COMPLETE", f"the stack writing the ARN ended {final!r}"
    failures = _create_failures(cfn, bad)
    assert sorted(failures) == ["Signer"], f"resources that failed: {sorted(failures)!r}"
    assert "HandlerErrorCode: InvalidRequest" in failures["Signer"], (
        f"the config failed without an InvalidRequest handler code: {failures['Signer']!r}")

    # Absent: no config under the refused description, and the dependent function never existed.
    assert _signers_for(lam, bad_fn) == [], "a config exists under the refused description"
    code, msg = _lambda_error(lambda: lam.get_function(FunctionName=bad_fn))
    assert code == "ResourceNotFoundException" and msg.startswith(
        "Function not found: arn:") and msg.endswith(f":function:{bad_fn}"), (
        f"reading the refused stack's function answered {code!r}: {msg!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
