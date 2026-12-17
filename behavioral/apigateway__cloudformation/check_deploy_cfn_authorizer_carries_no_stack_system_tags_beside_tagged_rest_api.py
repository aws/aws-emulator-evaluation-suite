"""deploy-cfn-authorizer-carries-no-stack-system-tags-beside-tagged-rest-api."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-authorizer-carries-no-stack-system-tags-beside-tagged-rest-api"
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


def _template(pool_name, api_name, gate_name, team):
    """A user pool, a tagged REST API and a Cognito authorizer on that API."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Users": {"Type": "AWS::Cognito::UserPool", "Properties": {"UserPoolName": pool_name}},
            "Api": {"Type": "AWS::ApiGateway::RestApi", "Properties": {
                "Name": api_name, "Tags": [{"Key": "team", "Value": team}]}},
            "Gate": {"Type": "AWS::ApiGateway::Authorizer", "Properties": {
                "RestApiId": {"Ref": "Api"},
                "Name": gate_name,
                "Type": "COGNITO_USER_POOLS",
                "ProviderARNs": [{"Fn::GetAtt": ["Users", "Arn"]}],
                "IdentitySource": "method.request.header.Authorization",
            }},
        },
        "Outputs": {
            "ApiId": {"Value": {"Ref": "Api"}},
            "GateId": {"Value": {"Ref": "Gate"}},
            "PoolArn": {"Value": {"Fn::GetAtt": ["Users", "Arn"]}},
        },
    })


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CloudFormation stamps its aws:cloudformation:* tags on a stack's REST API but not on the
    Authorizer beside it: the authorizer reads back untagged while its API carries the system set.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-resource-tags.html
    """
    cf = ctx.client("cloudformation")
    agw = ctx.client("apigateway")
    stack = ctx.unique_name("sim2real-xsvc-authtag-")
    pool_name = ctx.unique_name("sim2real-xsvc-authtag-pool-")
    api_name = ctx.unique_name("sim2real-xsvc-authtag-api-")
    gate_name = ctx.unique_name("gate-")
    team = ctx.unique_name("crew-")

    stack_id = create_stack(ctx, cf, stack, _template(pool_name, api_name, gate_name, team))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}"
    out = stack_outputs(cf, stack_id)
    api_id, gate_id = out["ApiId"], out["GateId"]
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), "REST API id is not 10 lowercase alphanumerics"
    assert re.fullmatch(r"[a-z0-9]{6}", gate_id), "authorizer id is not 6 lowercase alphanumerics"
    partition = stack_id.split(":")[1]

    # The REST API in the same stack carries the system tags, the stack tag and its own tag.
    want_api = {
        "aws:cloudformation:stack-name": stack,
        "aws:cloudformation:stack-id": stack_id,
        "aws:cloudformation:logical-id": "Api",
        "sim2real": stack,
        "team": team,
    }
    api_tags = agw.get_rest_api(restApiId=api_id).get("tags", {})
    assert api_tags == want_api, (
        f"REST API tag keys {sorted(api_tags)!r}, expected {sorted(want_api)!r}"
    )
    api_arn = f"arn:{partition}:apigateway:{ctx.region}::/restapis/{api_id}"
    listed_tags = agw.get_tags(resourceArn=api_arn).get("tags", {})
    assert listed_tags == want_api, f"GetTags on the API has keys {sorted(listed_tags)!r}"

    # The authorizer: Ref matches an independent list of the API's authorizers, read back untagged.
    listed = until(lambda: paginate(agw, "get_authorizers", "items", restApiId=api_id), bool)
    assert [(a["id"], a["name"]) for a in listed] == [(gate_id, gate_name)], (
        f"GetAuthorizers rows {[(a['id'] == gate_id, a['name']) for a in listed]!r}"
    )
    gate = agw.get_authorizer(restApiId=api_id, authorizerId=gate_id)
    seen = {k: gate.get(k) for k in ("type", "providerARNs", "identitySource")}
    assert seen == {"type": "COGNITO_USER_POOLS", "providerARNs": [out["PoolArn"]],
                    "identitySource": "method.request.header.Authorization"}, (
        f"authorizer reads {seen['type']!r}, {len(seen['providerARNs'] or [])} provider(s), "
        f"{seen['identitySource']!r}"
    )
    assert "tags" not in gate, f"the authorizer carries tags {sorted(gate['tags'])!r}"
    # API Gateway tags no authorizer, so its ARN is refused where the API's own ARN is answered.
    got = _refusal(lambda: agw.get_tags(resourceArn=f"{api_arn}/authorizers/{gate_id}"))
    assert got == ("BadRequestException", "Invalid ARN specified in the request"), (
        f"GetTags on the authorizer ARN answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
