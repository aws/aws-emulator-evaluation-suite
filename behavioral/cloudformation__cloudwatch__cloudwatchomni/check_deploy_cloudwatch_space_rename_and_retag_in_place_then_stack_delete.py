"""deploy-cloudwatch-space-rename-and-retag-in-place-then-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cloudwatch-space-rename-and-retag-in-place-then-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "cloudwatch", "cloudwatchomni"]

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


# ---- The Space template and its reads. ----

# A deleted space answers GetSpace as denied, not as not found.
_SPACE_GONE = ("AccessDeniedException", "Authorization failed")
_DOMAIN_GONE = ("ResourceNotFoundException", "Domain not found")
_TAG_KEY = "sim2real-space-owner"


def _template(role_name, domain_name, space_name, owner_tag):
    """A data-access role, the account's CloudWatch domain and one Space inside it."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "cloudwatch.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Reader": {"Type": "AWS::IAM::Role", "Properties": {
                "RoleName": role_name, "AssumeRolePolicyDocument": trust}},
            "Home": {"Type": "AWS::CloudWatch::Domain", "Properties": {
                "Name": domain_name, "IdentityProviders": ["IAM"]}},
            "Workspace": {"Type": "AWS::CloudWatch::Space", "Properties": {
                "Name": space_name,
                "DomainId": {"Fn::GetAtt": ["Home", "DomainId"]},
                "DataAccessRoleArn": {"Fn::GetAtt": ["Reader", "Arn"]},
                "Tags": [{"Key": _TAG_KEY, "Value": owner_tag}],
            }},
        },
        "Outputs": {
            "SpaceRef": {"Value": {"Ref": "Workspace"}},
            "SpaceId": {"Value": {"Fn::GetAtt": ["Workspace", "SpaceId"]}},
            "SpaceOwner": {"Value": {"Fn::GetAtt": ["Workspace", "OwnerAccountId"]}},
            "SpaceRegion": {"Value": {"Fn::GetAtt": ["Workspace", "Region"]}},
            "DomainId": {"Value": {"Fn::GetAtt": ["Home", "DomainId"]}},
            "DomainArn": {"Value": {"Fn::GetAtt": ["Home", "Arn"]}},
            "RoleArn": {"Value": {"Fn::GetAtt": ["Reader", "Arn"]}},
        },
    })


def _user_tags(cw, arn):
    """The Space's tags as CloudWatch lists them, without the aws:-reserved keys."""
    listed = cw.list_tags_for_resource(ResourceARN=arn)["Tags"]
    return {t["Key"]: t["Value"] for t in listed if not t["Key"].startswith("aws:")}


def _spaces_in(cwo, domain_id):
    """{spaceArn: (spaceId, name)} of every space ListSpaces reports in the domain."""
    return {s["spaceArn"]: (s["spaceId"], s["name"])
            for s in paginate(cwo, "list_spaces", "items", domainId=domain_id)}


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control",
      "resource:account-singleton:cloudwatch-domain")
def run(ctx) -> None:
    """A stack's CloudWatch Space reads back through GetSpace, ListSpaces and its CloudWatch tags,
    keeps its SpaceId through an in-place rename and retag, and is not found once the stack is gone.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cloudwatch-space.html
    """
    cf = ctx.client("cloudformation")
    cw = ctx.client("cloudwatch")
    cwo = ctx.client("cloudwatchomni")

    stack = ctx.unique_name("sim2real-cfnspace-")
    role = ctx.unique_name("sim2real-cfnspace-reader-")
    domain_name = ctx.unique_name("sim2real-cfnspace-home-")
    first_name = ctx.unique_name("sim2real-cfnspace-ws-")
    second_name = ctx.unique_name("sim2real-cfnspace-renamed-")

    stack_id = create_stack(ctx, cf, stack, _template(role, domain_name, first_name, "alpha"),
                            Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    space_id = out["SpaceId"]
    want_arn = f"arn:{partition}:cloudwatch:{ctx.region}:{ctx.account}:space/{space_id}"

    # Ref is the ARN, matched against the domain's own listing rather than a read keyed by it.
    listed = until(lambda: _spaces_in(cwo, out["DomainId"]), lambda m: want_arn in m)
    assert listed == {want_arn: (space_id, first_name)}, (
        f"ListSpaces in the stack's domain reads {listed!r}, expected only the stack's space"
    )
    assert out["SpaceRef"] == want_arn, f"Ref of the Space {out['SpaceRef']!r} != {want_arn!r}"

    got = cwo.get_space(spaceId=space_id)["space"]
    seen = {k: got.get(k) for k in ("spaceId", "spaceArn", "name", "domainArn",
                                    "dataAccessRoleArn", "ownerAccountId", "region")}
    want = {"spaceId": space_id, "spaceArn": want_arn, "name": first_name,
            "domainArn": out["DomainArn"], "dataAccessRoleArn": out["RoleArn"],
            "ownerAccountId": ctx.account, "region": ctx.region}
    assert seen == want, f"GetSpace reads {seen!r}, expected {want!r}"
    assert (out["SpaceOwner"], out["SpaceRegion"]) == (got["ownerAccountId"], got["region"]), (
        f"GetAtt OwnerAccountId/Region {(out['SpaceOwner'], out['SpaceRegion'])!r} differ from "
        f"GetSpace {(got['ownerAccountId'], got['region'])!r}"
    )
    tags_now = until(lambda: _user_tags(cw, want_arn), lambda t: _TAG_KEY in t)
    assert tags_now == {"sim2real": stack, _TAG_KEY: "alpha"}, (
        f"CloudWatch lists the space's tags as {tags_now!r}"
    )

    # Name and Tags update without interruption: the same SpaceId carries both new values.
    cf.update_stack(StackName=stack_id, Capabilities=["CAPABILITY_NAMED_IAM"],
                    TemplateBody=_template(role, domain_name, second_name, "beta"))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"rename update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    after = stack_outputs(cf, stack_id)
    assert (after["SpaceId"], after["SpaceRef"]) == (space_id, want_arn), (
        f"the rename replaced the space: SpaceId/Ref now {(after['SpaceId'], after['SpaceRef'])!r}"
    )
    renamed = until(lambda: cwo.get_space(spaceId=space_id)["space"],
                    lambda s: s["name"] == second_name)
    assert (renamed["spaceArn"], renamed["name"]) == (want_arn, second_name), (
        f"GetSpace after the rename reads {(renamed['spaceArn'], renamed['name'])!r}"
    )
    retagged = until(lambda: _user_tags(cw, want_arn), lambda t: t.get(_TAG_KEY) == "beta")
    assert retagged == {"sim2real": stack, _TAG_KEY: "beta"}, (
        f"CloudWatch lists the retagged space's tags as {retagged!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: cwo.get_space(spaceId=space_id))
    expect_error(lambda: cwo.get_space(spaceId=space_id), *_SPACE_GONE)
    expect_error(lambda: cwo.get_domain(domainId=out["DomainId"]), *_DOMAIN_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
