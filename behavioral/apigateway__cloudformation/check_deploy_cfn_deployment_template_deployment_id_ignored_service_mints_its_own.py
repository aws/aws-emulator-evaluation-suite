"""deploy-cfn-deployment-template-deployment-id-ignored-service-mints-its-own."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-deployment-template-deployment-id-ignored-service-mints-its-own"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation"]

# CloudFormation helpers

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
    """CreateStack with a tag naming the stack; the delete is registered before the call."""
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


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


def _refusal(fn, undo=None):
    """``(code, message)`` of the ClientError ``fn()`` raises; an unexpected success fails.

    On that success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


# The template and the check

_PINNED_ID = "pin0d3"
_SHAPES = {"ApiId": re.compile(r"[a-z0-9]{10}"), "ReleaseAttr": re.compile(r"[a-z0-9]{6}")}


def _template(api_name, pinned=None):
    """A REST API with one mock GET and a Deployment, which sets DeploymentId when ``pinned``."""
    release = {"RestApiId": {"Ref": "Api"}, "Description": "release"}
    if pinned is not None:
        release["DeploymentId"] = pinned
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Api": {"Type": "AWS::ApiGateway::RestApi", "Properties": {"Name": api_name}},
            "RootGet": {"Type": "AWS::ApiGateway::Method", "Properties": {
                "RestApiId": {"Ref": "Api"},
                "ResourceId": {"Fn::GetAtt": ["Api", "RootResourceId"]},
                "HttpMethod": "GET",
                "AuthorizationType": "AWS_IAM",
                "Integration": {"Type": "MOCK",
                                "RequestTemplates": {"application/json": '{"statusCode": 200}'}},
            }},
            "Release": {"Type": "AWS::ApiGateway::Deployment", "DependsOn": "RootGet",
                        "Properties": release},
        },
        "Outputs": {
            "ApiId": {"Value": {"Ref": "Api"}},
            "ReleaseAttr": {"Value": {"Fn::GetAtt": ["Release", "DeploymentId"]}},
        },
    })


def _deployment_ids(agw, api_id):
    return [d["id"] for d in paginate(agw, "get_deployments", "items", restApiId=api_id)]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeploymentId is read-only on AWS::ApiGateway::Deployment: a template setting it deploys,
    but API Gateway mints its own id, which GetAtt returns, and the templated id names nothing.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-apigateway-deployment.html
    """
    cf = ctx.client("cloudformation")
    agw = ctx.client("apigateway")
    plain_api = ctx.unique_name("sim2real-xsvc-depro-plain-")
    pinned_api = ctx.unique_name("sim2real-xsvc-depro-pin-")

    # Twin without DeploymentId: the same template deploys with a service-minted id.
    plain_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-depro-plainstack-"),
                            _template(plain_api))
    status = wait_stack(cf, plain_id)
    assert status == "CREATE_COMPLETE", (
        f"plain stack ended {status!r}: {decisive_rows(stack_events(cf, plain_id))!r}"
    )
    plain = stack_outputs(cf, plain_id)
    for key, shape in _SHAPES.items():
        assert shape.fullmatch(plain[key]), f"plain {key} is not {shape.pattern}"
    listed = until(lambda: _deployment_ids(agw, plain["ApiId"]), bool)
    assert listed == [plain["ReleaseAttr"]], (
        f"plain API lists {len(listed)} deployment(s); GetAtt id among them: "
        f"{plain['ReleaseAttr'] in listed!r}"
    )

    pinned_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-depro-pinstack-"),
                             _template(pinned_api, _PINNED_ID))
    status = wait_stack(cf, pinned_id)
    assert status == "CREATE_COMPLETE", (
        f"stack setting DeploymentId ended {status!r}: "
        f"{decisive_rows(stack_events(cf, pinned_id))!r}; "
        f"validation {validation_rows(cf, pinned_id)!r}"
    )
    pinned = stack_outputs(cf, pinned_id)
    attr = pinned["ReleaseAttr"]
    for key, shape in _SHAPES.items():
        assert shape.fullmatch(pinned[key]), f"pinned {key} is not {shape.pattern}"
    assert attr != _PINNED_ID, f"GetAtt DeploymentId is the templated value {attr!r}"
    physical = cf.describe_stack_resource(
        StackName=pinned_id, LogicalResourceId="Release"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == attr, "the Deployment's physical id is not its GetAtt DeploymentId"
    listed = until(lambda: _deployment_ids(agw, pinned["ApiId"]), bool)
    assert listed == [attr], (
        f"API lists {len(listed)} deployment(s); GetAtt id among them: {attr in listed!r}; "
        f"templated id among them: {_PINNED_ID in listed!r}"
    )
    got = agw.get_deployment(restApiId=pinned["ApiId"], deploymentId=attr)
    assert (got["id"], got.get("description")) == (attr, "release"), (
        f"GetDeployment by the GetAtt id read description {got.get('description')!r}"
    )
    got = _refusal(lambda: agw.get_deployment(restApiId=pinned["ApiId"], deploymentId=_PINNED_ID))
    assert got == ("NotFoundException", "Invalid Deployment identifier specified"), (
        f"GetDeployment by the templated id answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
