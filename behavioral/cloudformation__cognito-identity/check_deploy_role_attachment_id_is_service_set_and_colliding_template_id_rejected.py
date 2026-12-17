"""deploy-role-attachment-id-is-service-set-and-colliding-template-id-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-role-attachment-id-is-service-set-and-colliding-template-id-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "cognito-identity"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0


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


_POOL_ID = re.compile(r"[a-z]{2}(-[a-z]+)+-[0-9]:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _template(pool_name, attachment_id=None):
    """A guest pool, its unauthenticated role and the attachment; ``attachment_id`` sets Id."""
    attachment = {
        "IdentityPoolId": {"Ref": "Pool"},
        "Roles": {"unauthenticated": {"Fn::GetAtt": ["GuestRole", "Arn"]}},
    }
    if attachment_id is not None:
        attachment["Id"] = attachment_id
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": "cognito-identity.amazonaws.com"},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {"cognito-identity.amazonaws.com:aud": {"Ref": "Pool"}},
                "ForAnyValue:StringLike": {"cognito-identity.amazonaws.com:amr": "unauthenticated"},
            },
        }],
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Pool": {"Type": "AWS::Cognito::IdentityPool", "Properties": {
                "IdentityPoolName": pool_name, "AllowUnauthenticatedIdentities": True,
            }},
            "GuestRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": trust,
                "Tags": [{"Key": "sim2real", "Value": pool_name}],
            }},
            "Attachment": {"Type": "AWS::Cognito::IdentityPoolRoleAttachment",
                           "Properties": attachment},
        },
        "Outputs": {
            "PoolRef": {"Value": {"Ref": "Pool"}},
            "RoleArn": {"Value": {"Fn::GetAtt": ["GuestRole", "Arn"]}},
            "AttachmentRef": {"Value": {"Ref": "Attachment"}},
            "AttachmentId": {"Value": {"Fn::GetAtt": ["Attachment", "Id"]}},
        },
    })


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role attachment's Fn::GetAtt Id is its pool's id whatever Id the template sets; a template
    Id naming another stack's attachment fails that create and rolls back, leaving the other intact.
    """
    cf = ctx.client("cloudformation")
    ci = ctx.client("cognito-identity")
    caps = ["CAPABILITY_IAM"]
    preset = ctx.unique_name("sim2real-preset-attachment-")

    # Control: no Id in the template.
    ok_stack = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-cfnatt-ok-"),
                            _template(ctx.unique_name("sim2real-xsvc-cfnatt-ok-pool-")),
                            Capabilities=caps)
    status = wait_stack(cf, ok_stack)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, ok_stack))!r}"
    )
    out = stack_outputs(cf, ok_stack)
    pool_id = out["PoolRef"]
    assert _POOL_ID.fullmatch(pool_id) and pool_id.startswith(f"{ctx.region}:"), (
        f"pool Ref {pool_id!r} is not <region>:<guid>"
    )
    assert (out["AttachmentId"], out["AttachmentRef"]) == (pool_id, pool_id), (
        f"attachment GetAtt Id {out['AttachmentId']!r} and Ref {out['AttachmentRef']!r}, "
        f"expected the pool id {pool_id!r}"
    )
    want_roles = (pool_id, {"unauthenticated": out["RoleArn"]})
    roles = ci.get_identity_pool_roles(IdentityPoolId=pool_id)
    assert (roles["IdentityPoolId"], roles.get("Roles")) == want_roles, (
        f"GetIdentityPoolRoles answered {roles!r}, expected {want_roles!r}"
    )

    # A template Id that names nothing deploys, and GetAtt Id still reports the service's value.
    free_stack = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-cfnatt-free-"),
                              _template(ctx.unique_name("sim2real-xsvc-cfnatt-free-pool-"), preset),
                              Capabilities=caps)
    status = wait_stack(cf, free_stack)
    assert status == "CREATE_COMPLETE", (
        f"stack with a free template Id ended {status!r}: {decisive_rows(stack_events(cf, free_stack))!r}"
    )
    free = stack_outputs(cf, free_stack)
    free_pool = free["PoolRef"]
    assert _POOL_ID.fullmatch(free_pool) and free_pool != pool_id, f"second pool Ref {free_pool!r}"
    assert (free["AttachmentId"], free["AttachmentRef"]) == (free_pool, free_pool), (
        f"with Id {preset!r} in the template, GetAtt Id is {free['AttachmentId']!r} and Ref "
        f"{free['AttachmentRef']!r}, expected the pool id {free_pool!r}"
    )
    free_roles = ci.get_identity_pool_roles(IdentityPoolId=free_pool)
    assert free_roles.get("Roles") == {"unauthenticated": free["RoleArn"]}, (
        f"GetIdentityPoolRoles of the second pool answered {free_roles!r}"
    )

    # The same template with Id set to the control attachment's id is refused at the attachment.
    clash_stack = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-cfnatt-clash-"),
                               _template(ctx.unique_name("sim2real-xsvc-cfnatt-clash-pool-"), pool_id),
                               Capabilities=caps)
    status = wait_stack(cf, clash_stack)
    events = stack_events(cf, clash_stack)
    rows = decisive_rows(events, "Pool", "GuestRole", "Attachment")
    assert status == "ROLLBACK_COMPLETE", f"colliding-Id stack ended {status!r}: {rows!r}"
    failed = [e for e in events
              if e["LogicalResourceId"] == "Attachment" and e["ResourceStatus"] == "CREATE_FAILED"]
    assert len(failed) == 1 and pool_id in (failed[0].get("ResourceStatusReason") or ""), (
        f"expected one Attachment CREATE_FAILED naming the colliding id, got {rows!r}"
    )
    assert ("Attachment", "CREATE_COMPLETE") not in rows, f"the colliding attachment was created: {rows!r}"
    made = {e.get("PhysicalResourceId") for e in events
            if e["LogicalResourceId"] == "Pool" and e["ResourceStatus"] == "CREATE_COMPLETE"}
    assert len(made) == 1, f"expected one rolled-back pool, got {sorted(made)!r}"
    (clash_pool,) = made
    assert _POOL_ID.fullmatch(clash_pool) and clash_pool not in (pool_id, free_pool), (
        f"rolled-back pool id {clash_pool!r}"
    )
    try:
        gone = ci.describe_identity_pool(IdentityPoolId=clash_pool)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        assert got == ("ResourceNotFoundException", f"IdentityPool '{clash_pool}' not found."), (
            f"DescribeIdentityPool of the rolled-back pool gave {got!r}"
        )
    else:
        raise AssertionError(f"the rolled-back pool still describes: {gone!r}")
    roles = ci.get_identity_pool_roles(IdentityPoolId=pool_id)
    assert (roles["IdentityPoolId"], roles.get("Roles")) == want_roles, (
        f"after the refused stack the control pool's roles read {roles!r}, expected {want_roles!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
