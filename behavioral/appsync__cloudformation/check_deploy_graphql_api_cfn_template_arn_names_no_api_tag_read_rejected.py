"""deploy-graphql-api-cfn-template-arn-names-no-api-tag-read-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-graphql-api-cfn-template-arn-names-no-api-tag-read-rejected"
GROUP = "deploy"
SERVICES = ["appsync", "cloudformation"]

# ---- CloudFormation helpers ----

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


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")

# ---- Check-specific: the template, then run(). ----

# The API id inside the templated Arn: well formed, and never minted by this check.
_PLACED_ID = "yyyyyyyyyyyyyyyyyyyyyyyyyy"


def _template(api_name, owner):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Api": {"Type": "AWS::AppSync::GraphQLApi", "Properties": {
                "Name": api_name, "AuthenticationType": "AWS_IAM", "Arn": {"Fn::Sub": "arn:${AWS::Partition}:appsync:${AWS::Region}:${AWS::AccountId}:apis/"
                                       + _PLACED_ID},
                "Tags": [{"Key": "owner", "Value": owner}],
            }},
        },
        "Outputs": {
            "ApiId": {"Value": {"Fn::GetAtt": ["Api", "ApiId"]}},
            "ApiArn": {"Value": {"Fn::GetAtt": ["Api", "Arn"]}},
            "ApiRef": {"Value": {"Ref": "Api"}},
        },
    })


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """Arn of AWS::AppSync::GraphQLApi is read-only: a templated Arn is not the API's, so a tag
    read on it is refused NotFoundException while GetAtt Arn reads the template's tags.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-appsync-graphqlapi.html
    """
    cf = ctx.client("cloudformation")
    appsync = ctx.client("appsync")
    api_name = ctx.unique_name("sim2real-xsvc-tplarn-")
    stack_name = ctx.unique_name("sim2real-xsvc-tplarn-stack-")
    owner = ctx.unique_name("team-")

    stack_id = create_stack(ctx, cf, stack_name, _template(api_name, owner))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    placed_arn = f"arn:{partition}:appsync:{ctx.region}:{ctx.account}:apis/{_PLACED_ID}"
    minted = f"arn:{partition}:appsync:{ctx.region}:{ctx.account}:apis/{out['ApiId']}"
    assert out["ApiArn"] == minted, "GetAtt Arn does not name the GetAtt ApiId"
    assert out["ApiArn"] != placed_arn, "GetAtt Arn is the ARN the template wrote"
    arns = until(
        lambda: [a["arn"] for a in paginate(appsync, "list_graphql_apis", "graphqlApis")
                 if a["name"] == api_name],
        bool,
    )
    assert arns == [minted], f"ListGraphqlApis lists {len(arns)} API(s) named for the stack"

    # Positive control: the tag read on GetAtt Arn returns the template's, the stack's and
    # CloudFormation's own tags.
    want = {
        "owner": owner, "sim2real": stack_name, "aws:cloudformation:stack-name": stack_name,
        "aws:cloudformation:stack-id": stack_id, "aws:cloudformation:logical-id": "Api",
    }
    held = until(lambda: appsync.list_tags_for_resource(resourceArn=out["ApiArn"]).get("tags", {}),
                 lambda t: t == want)
    assert held == want, f"tags on GetAtt Arn are {sorted(held)!r}"

    # The one break: the same read on the ARN the template wrote.
    refusal = ("NotFoundException", "Resource was not found")
    expect_error(lambda: appsync.list_tags_for_resource(resourceArn=placed_arn), *refusal)
    refusal = ("NotFoundException", "API not found.")
    expect_error(lambda: appsync.get_graphql_api(apiId=_PLACED_ID), *refusal)
    listed = [a["arn"] for a in paginate(appsync, "list_graphql_apis", "graphqlApis")]
    assert placed_arn not in listed, "an API holds the ARN the template wrote"

    # The identical read on the minted ARN still answers after the refusal.
    again = appsync.list_tags_for_resource(resourceArn=out["ApiArn"]).get("tags", {})
    assert again == want, f"tags on GetAtt Arn after the refusal are {sorted(again)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
