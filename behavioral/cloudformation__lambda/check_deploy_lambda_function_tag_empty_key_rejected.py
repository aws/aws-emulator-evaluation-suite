"""deploy-lambda-function-tag-empty-key-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-function-tag-empty-key-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_SETTLED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})
_HANDLER = "def handler(event, context):\n    return event\n"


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


def _template(function_name: str, tag_key: str) -> dict:
    """A role and a function carrying one resource tag ``tag_key`` = ``cobalt``."""
    return {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "FnRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]}}},
            "Tagged": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": function_name, "Runtime": "python3.13",
                "Handler": "index.handler", "Role": {"Fn::GetAtt": ["FnRole", "Arn"]},
                "Code": {"ZipFile": _HANDLER},
                "Tags": [{"Key": tag_key, "Value": "cobalt"}]}},
        },
    }


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A function tag whose Key is the empty string fails property validation before the function
    exists; a one-character key deploys and ListTags returns it beside the propagated stack tag.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    bad_fn = ctx.unique_name("sim2real-xsvc-tagkeybadfn-")
    bad_id = _deploy(ctx, cfn, ctx.unique_name("sim2real-xsvc-tagkeybad-"), _template(bad_fn, ""))
    status = _stack_status(cfn, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"empty-key stack ended {status!r}, expected ROLLBACK_COMPLETE"
    found = _validation_errors(cfn, bad_id)
    expected = [("Tagged", "/Resources/Tagged/Properties/Tags/0/Key",
                 "#/Tags/0/Key: expected minLength: 1, actual: 0")]
    assert found == expected, f"validation errors {found!r}, expected {expected!r}"
    made = cfn.describe_stack_resources(StackName=bad_id)["StackResources"]
    assert made == [], f"the refused stack created resources: {[r['LogicalResourceId'] for r in made]!r}"
    partition = bad_id.split(":")[1]
    bad_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{bad_fn}"
    got = _refusal(lambda: lam.get_function(FunctionName=bad_fn))
    assert got == ("ResourceNotFoundException", f"Function not found: {bad_arn}"), (
        f"GetFunction on the refused stack's function answered {got!r}")

    # The legal neighbour: the schema's minimum key length of one character.
    good_stack = ctx.unique_name("sim2real-xsvc-tagkeyok-")
    good_fn = ctx.unique_name("sim2real-xsvc-tagkeyokfn-")
    good_id = _deploy(ctx, cfn, good_stack, _template(good_fn, "k"))
    status = _stack_status(cfn, good_id)
    assert status == "CREATE_COMPLETE", f"control stack ended {status!r}, expected CREATE_COMPLETE"
    good_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{good_fn}"
    on_fn = lam.list_tags(Resource=good_arn)["Tags"]
    seen = {k: on_fn.get(k) for k in ("k", "sim2real")}
    assert seen == {"k": "cobalt", "sim2real": good_stack}, (
        f"ListTags for the template tag and the stack tag {seen!r}, expected k=cobalt and "
        f"sim2real=<stack name>")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
