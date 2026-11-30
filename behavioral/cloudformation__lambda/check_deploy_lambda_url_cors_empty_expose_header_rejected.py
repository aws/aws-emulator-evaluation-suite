"""deploy-lambda-url-cors-empty-expose-header-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-url-cors-empty-expose-header-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_SETTLED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})
_EXPOSED = "x-request-trace"
_HANDLER = "def handler(event, context):\n    return {'statusCode': 204}\n"


def _stack_status(cfn, stack_id: str, wanted=_SETTLED, budget_s: float = 420.0) -> str:
    """Read DescribeStacks every 3 s until the stack reaches one of ``wanted``."""
    give_up = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in wanted:
            return status
        if time.monotonic() > give_up:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f} s")
        time.sleep(3)


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete the stack by id and wait for DELETE_COMPLETE; any other end raises."""
    status = _stack_status(cfn, stack_id)
    if status == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    status = _stack_status(cfn, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"}, 600.0)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _deploy(ctx, cfn, name: str, body: dict) -> str:
    """CreateStack carrying the sim2real tag; its delete is registered before the call returns."""
    held: dict = {}

    def undo() -> None:
        if "id" in held:
            _remove_stack(cfn, held["id"])

    ctx.on_cleanup(undo)
    held["id"] = cfn.create_stack(
        StackName=name, TemplateBody=json.dumps(body), Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": name}],
    )["StackId"]
    return held["id"]


def _validation_errors(cfn, stack_id: str) -> list:
    """``(logical id, path, reason)`` of every VALIDATION_ERROR operation event, sorted."""
    rows, token = [], None
    while True:
        page = cfn.describe_events(StackName=stack_id, **({"NextToken": token} if token else {}))
        rows += [(e.get("LogicalResourceId"), e.get("ValidationPath"),
                  e.get("ValidationStatusReason"))
                 for e in page["OperationEvents"] if e.get("EventType") == "VALIDATION_ERROR"]
        token = page.get("NextToken")
        if not token:
            return sorted(rows)


def _refusal(fn) -> tuple:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _template(function_name: str, exposed: list) -> dict:
    """A role, a function and an IAM-authenticated URL whose CORS exposes ``exposed``."""
    return {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "ExecRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]}}},
            "Worker": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": function_name, "Runtime": "python3.13",
                "Handler": "index.handler", "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]},
                "Code": {"ZipFile": _HANDLER}}},
            "WorkerUrl": {"Type": "AWS::Lambda::Url", "Properties": {
                "TargetFunctionArn": {"Ref": "Worker"}, "AuthType": "AWS_IAM",
                "Cors": {"AllowOrigins": ["https://portal.example.org"],
                         "ExposeHeaders": exposed}}},
        },
    }


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An empty first member of a function URL's Cors.ExposeHeaders fails property validation at its
    index before any resource exists; the same list without it deploys and reads back from Lambda.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    bad_fn = ctx.unique_name("sim2real-xsvc-exphdrbadfn-")
    bad_id = _deploy(ctx, cfn, ctx.unique_name("sim2real-xsvc-exphdrbad-"),
                     _template(bad_fn, ["", _EXPOSED]))
    status = _stack_status(cfn, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"empty-header stack ended {status!r}, expected ROLLBACK_COMPLETE"
    found = _validation_errors(cfn, bad_id)
    expected = [("WorkerUrl", "/Resources/WorkerUrl/Properties/Cors/ExposeHeaders/0",
                 "#/Cors/ExposeHeaders/0: expected minLength: 1, actual: 0")]
    assert found == expected, f"validation errors {found!r}, expected {expected!r}"
    made = cfn.describe_stack_resources(StackName=bad_id)["StackResources"]
    assert made == [], f"the refused stack created resources: {[r['LogicalResourceId'] for r in made]!r}"
    partition = bad_id.split(":")[1]
    bad_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{bad_fn}"
    got = _refusal(lambda: lam.get_function(FunctionName=bad_fn))
    assert got == ("ResourceNotFoundException", f"Function not found: {bad_arn}"), (
        f"GetFunction on the refused stack's function answered {got!r}")

    # The legal neighbour: the same header list with only its non-empty member.
    good_fn = ctx.unique_name("sim2real-xsvc-exphdrokfn-")
    good_id = _deploy(ctx, cfn, ctx.unique_name("sim2real-xsvc-exphdrok-"),
                      _template(good_fn, [_EXPOSED]))
    status = _stack_status(cfn, good_id)
    assert status == "CREATE_COMPLETE", f"control stack ended {status!r}, expected CREATE_COMPLETE"
    cors = lam.get_function_url_config(FunctionName=good_fn)["Cors"]
    seen = (cors.get("ExposeHeaders"), cors.get("AllowOrigins"))
    want = ([_EXPOSED], ["https://portal.example.org"])
    assert seen == want, f"GetFunctionUrlConfig (ExposeHeaders, AllowOrigins) {seen!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
