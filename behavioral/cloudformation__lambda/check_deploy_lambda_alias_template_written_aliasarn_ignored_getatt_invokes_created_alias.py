"""deploy-lambda-alias-template-written-aliasarn-ignored-getatt-invokes-created-alias."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-alias-template-written-aliasarn-ignored-getatt-invokes-created-alias"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_ECHO = ("def handler(event, context):\n"
         "    return {'called_as': context.invoked_function_arn,\n"
         "            'version': context.function_version}\n")


def _after(cf, stack_id: str, budget_s: float = 600.0) -> dict:
    """The stack once its status stops ending in _IN_PROGRESS."""
    deadline = time.monotonic() + budget_s
    while True:
        stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _delete(cf, stack_id: str) -> None:
    """DeleteStack and wait; anything but DELETE_COMPLETE raises."""
    if cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"] == "DELETE_COMPLETE":
        return
    cf.delete_stack(StackName=stack_id)
    end = _after(cf, stack_id)["StackStatus"]
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"the stack delete ended {end!r}")


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _refusal(fn) -> tuple:
    """(code, message) of what ``fn`` raises; a success fails the check."""
    try:
        res = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {res!r}")


def _expect_refused(got: tuple, code: str, head: str, tail: str) -> None:
    """The refusal carries ``code``; its message is ``head``, the ARN the call named, ``tail``."""
    message = got[1]
    assert got[0] == code and message.startswith(head) and message.endswith(tail), (
        f"refused with {got[0]!r}, expected {code!r}; message opens with {head!r}: "
        f"{message.startswith(head)!r}, closes with {tail!r}: {message.endswith(tail)!r}")


def _estate(fn_name: str, written: str | None, with_aliases: bool) -> str:
    """Function with aliases ``live`` (AliasArn set to ``written``) and ``plain`` on $LATEST."""
    resources = {
        "Role": {"Type": "AWS::IAM::Role", "Properties": {
            "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole"}]}}},
        "Echo": {"Type": "AWS::Lambda::Function", "Properties": {
            "FunctionName": fn_name, "Runtime": "python3.13", "Handler": "index.handler",
            "Role": {"Fn::GetAtt": ["Role", "Arn"]}, "Code": {"ZipFile": _ECHO}}},
    }
    outputs = {"Fn": {"Value": {"Fn::GetAtt": ["Echo", "Arn"]}}}
    if with_aliases:
        resources["Live"] = {"Type": "AWS::Lambda::Alias", "Properties": {
            "FunctionName": {"Ref": "Echo"}, "Name": "live", "FunctionVersion": "$LATEST",
            "AliasArn": written}}
        resources["Plain"] = {"Type": "AWS::Lambda::Alias", "Properties": {
            "FunctionName": {"Ref": "Echo"}, "Name": "plain", "FunctionVersion": "$LATEST"}}
        outputs.update({
            "LiveRef": {"Value": {"Ref": "Live"}},
            "LiveArn": {"Value": {"Fn::GetAtt": ["Live", "AliasArn"]}},
            "PlainArn": {"Value": {"Fn::GetAtt": ["Plain", "AliasArn"]}},
        })
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """AliasArn is read-only: an ARN a template writes is not the alias's, GetAtt and Ref give the
    created alias, which invokes; removing that alias from the stack leaves it in Lambda.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-alias.html
    """
    cf = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    fn_name = ctx.unique_name("sim2real-xsvc-aliasarn-") + "-echo"
    fn_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    written = f"{fn_arn}:decoy"

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    stack_id = cf.create_stack(StackName=fn_name, TemplateBody=_estate(fn_name, written, True),
                               Capabilities=["CAPABILITY_IAM"],
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["StackId"]
    ctx.on_cleanup(lambda: _delete(cf, stack_id))
    stack = _after(cf, stack_id)
    assert stack["StackStatus"] == "CREATE_COMPLETE", (
        f"a template writing AliasArn ended {stack['StackStatus']!r}")
    out = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}
    reported = (out["LiveRef"], out["LiveArn"], out["PlainArn"])
    assert reported == (f"{fn_arn}:live", f"{fn_arn}:live", f"{fn_arn}:plain"), (
        f"Ref/GetAtt of the aliases point at the written ARN: {written in reported!r}; "
        f"live matches its own name: {out['LiveArn'] == f'{fn_arn}:live'!r}")

    live = lam.get_alias(FunctionName=fn_name, Name="live")
    assert (live["AliasArn"], live["FunctionVersion"]) == (f"{fn_arn}:live", "$LATEST"), (
        f"Lambda reads alias live at version {live['FunctionVersion']!r}")
    _expect_refused(_refusal(lambda: lam.get_alias(FunctionName=fn_name, Name="decoy")),
                    "ResourceNotFoundException", "Cannot find alias arn: arn:", "-echo:decoy")

    reply = lam.invoke(FunctionName=out["LiveArn"], Payload=b"{}")
    body = json.loads(reply["Payload"].read())
    assert ("FunctionError" not in reply, body) == (
        True, {"called_as": f"{fn_arn}:live", "version": "$LATEST"}), (
        f"invoking GetAtt AliasArn gave error {reply.get('FunctionError')!r}, "
        f"version {body.get('version') if isinstance(body, dict) else body!r}")

    # Drop both aliases from the template; each is deleted by the identifier the stack holds.
    cf.update_stack(StackName=stack_id, TemplateBody=_estate(fn_name, None, False),
                    Capabilities=["CAPABILITY_IAM"], Tags=[{"Key": "sim2real", "Value": CHECK}])
    updated = _after(cf, stack_id)
    assert updated["StackStatus"] == "UPDATE_COMPLETE", (
        f"removing the aliases ended {updated['StackStatus']!r}")
    _expect_refused(_refusal(lambda: lam.get_alias(FunctionName=fn_name, Name="plain")),
                    "ResourceNotFoundException", "Cannot find alias arn: arn:", "-echo:plain")
    kept = lam.get_alias(FunctionName=fn_name, Name="live")
    assert kept["AliasArn"] == f"{fn_arn}:live", "alias live is no longer readable"

    _delete(cf, stack_id)
    _expect_refused(_refusal(lambda: lam.get_alias(FunctionName=fn_name, Name="live")),
                    "ResourceNotFoundException", "Cannot find alias arn: arn:", "-echo:live")
    _expect_refused(_refusal(lambda: lam.get_function(FunctionName=fn_name)),
                    "ResourceNotFoundException", "Function not found: arn:", "-echo")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
