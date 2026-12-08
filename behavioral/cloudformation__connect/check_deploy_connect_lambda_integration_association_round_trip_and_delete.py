"""deploy-connect-lambda-integration-association-round-trip-and-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-connect-lambda-integration-association-round-trip-and-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "connect"]

# ---- CloudFormation and Connect helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def masked_error(fn, *run_values):
    """``(code, message)`` of the ClientError ``fn()`` raises, each run value read as ``<id>``.

    A call that succeeds fails here, so a refusal is never read from a success.
    """
    try:
        result = fn()
    except ClientError as exc:
        text = exc.response["Error"].get("Message") or ""
        for value in sorted(run_values, key=len, reverse=True):
            text = text.replace(value, "<id>")
        return exc.response["Error"].get("Code"), text
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_HANDLER_CODE = "def handler(event, context):\n    return {\"route\": \"priority\"}\n"


def _template(alias, role_name, function_name, with_association=True):
    resources = {
        "Center": {
            "Type": "AWS::Connect::Instance",
            "Properties": {
                "IdentityManagementType": "CONNECT_MANAGED",
                "InstanceAlias": alias,
                "Attributes": {"InboundCalls": False, "OutboundCalls": False},
            },
        },
        "RouterRole": {
            "Type": "AWS::IAM::Role",
            "Properties": {
                "RoleName": role_name,
                "AssumeRolePolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow",
                                   "Principal": {"Service": "lambda.amazonaws.com"},
                                   "Action": "sts:AssumeRole"}],
                },
            },
        },
        "Router": {
            "Type": "AWS::Lambda::Function",
            "Properties": {
                "FunctionName": function_name,
                "Runtime": "python3.12",
                "Handler": "index.handler",
                "Role": {"Fn::GetAtt": ["RouterRole", "Arn"]},
                "Code": {"ZipFile": _HANDLER_CODE},
            },
        },
    }
    outputs = {
        "CenterArn": {"Value": {"Fn::GetAtt": ["Center", "Arn"]}},
        "RouterArn": {"Value": {"Fn::GetAtt": ["Router", "Arn"]}},
    }
    if with_association:
        resources["RouterLink"] = {
            "Type": "AWS::Connect::IntegrationAssociation",
            "Properties": {
                "InstanceId": {"Fn::GetAtt": ["Center", "Arn"]},
                "IntegrationType": "LAMBDA_FUNCTION",
                "IntegrationArn": {"Fn::GetAtt": ["Router", "Arn"]},
            },
        }
        outputs["LinkRef"] = {"Value": {"Ref": "RouterLink"}}
        outputs["LinkId"] = {"Value": {"Fn::GetAtt": ["RouterLink", "IntegrationAssociationId"]}}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": outputs,
    })


def _functions(connect, instance_id):
    return sorted(paginate(connect, "list_lambda_functions", "LambdaFunctions",
                           InstanceId=instance_id))


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation Lambda integration association makes Connect list the function as usable.

    Ref and the id GetAtt name instance, type and function; the function joins the instance's
    Lambda list, a stack update dropping the association removes it, and the stack delete ends it.
    """
    cfn = ctx.client("cloudformation")
    connect = ctx.client("connect")
    alias = ctx.unique_name("sim2real-iax-")
    stack = ctx.unique_name("sim2real-cfnia-")
    role_name = ctx.unique_name("sim2real-ia-role-")
    function_name = ctx.unique_name("sim2real-ia-router-")

    stack_id = create_stack(ctx, cfn, stack, _template(alias, role_name, function_name),
                            Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cfn, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}"
    )
    out = stack_outputs(cfn, stack_id)
    instance_id = out["CenterArn"].rsplit("/", 1)[1]
    function_arn = out["RouterArn"]
    partition = stack_id.split(":")[1]
    assert function_arn == (
        f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{function_name}"
    ), f"function GetAtt Arn {function_arn!r}"

    # The association's identifier joins its three primary identifiers; Ref and GetAtt agree.
    link_id = f"{out['CenterArn']}|LAMBDA_FUNCTION|{function_arn}"
    assert (out["LinkRef"], out["LinkId"]) == (link_id, link_id), (
        f"Ref {out['LinkRef']!r} and GetAtt {out['LinkId']!r}, expected {link_id!r}"
    )

    # The use: Connect now lists the function as one this instance's flows may invoke.
    functions = until(lambda: _functions(connect, instance_id), bool)
    assert functions == [function_arn], f"ListLambdaFunctions {functions!r}"

    # Child before parent: dropping only the association removes it while the instance answers.
    cfn.update_stack(StackName=stack_id,
                     TemplateBody=_template(alias, role_name, function_name,
                                            with_association=False),
                     Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cfn, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"association-removing update ended {status!r}"
    functions = until(lambda: _functions(connect, instance_id), lambda r: r == [])
    assert functions == [], f"after dropping the association ListLambdaFunctions {functions!r}"
    instance = connect.describe_instance(InstanceId=instance_id)["Instance"]
    assert instance["InstanceStatus"] == "ACTIVE", f"instance after child delete {instance!r}"

    delete_stack(cfn, stack_id)
    until_raises(lambda: connect.describe_instance(InstanceId=instance_id))
    got = masked_error(lambda: connect.describe_instance(InstanceId=instance_id), instance_id)
    assert got == ("ResourceNotFoundException", "Instance <id> not found"), (
        f"DescribeInstance after the stack delete answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
