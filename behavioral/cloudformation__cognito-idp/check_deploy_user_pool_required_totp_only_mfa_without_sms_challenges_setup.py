"""deploy-user-pool-required-totp-only-mfa-without-sms-challenges-setup."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-user-pool-required-totp-only-mfa-without-sms-challenges-setup"
GROUP = "deploy"
SERVICES = ["cloudformation", "cognito-idp"]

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


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where only the resource's own not-found codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, floor_s, reserve_s=60.0):
    """A wait bounded by the check's remaining budget less a reserve, never under ``floor_s``."""
    left = ctx.time_left()
    return floor_s if left is None else max(floor_s, left - reserve_s)


def _template(pool_name):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Pool": {"Type": "AWS::Cognito::UserPool", "Properties": {
            "UserPoolName": pool_name,
            "MfaConfiguration": "ON",
            "EnabledMfas": ["SOFTWARE_TOKEN_MFA"],
            "UserPoolTags": {"sim2real-up-name": pool_name},
        }}},
        "Outputs": {
            "PoolRef": {"Value": {"Ref": "Pool"}},
            "PoolArn": {"Value": {"Fn::GetAtt": ["Pool", "Arn"]}},
        },
    })


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack user pool with MfaConfiguration ON and only TOTP enabled, no SMS, deploys and reads
    back as required TOTP MFA with no SMS MFA; a password sign-in then challenges MFA_SETUP offering
    only SOFTWARE_TOKEN_MFA, and the stack delete removes the pool.
    """
    cf = ctx.client("cloudformation")
    cog = ctx.client("cognito-idp")
    stack = ctx.unique_name("sim2real-xsvc-upmfa-")
    pool_name = ctx.unique_name("sim2real-xsvc-upmfa-p-")

    stack_id = create_stack(ctx, cf, stack, _template(pool_name))
    status = wait_stack(cf, stack_id, timeout_s=_wait_s(ctx, 120.0, 240.0))
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    partition = stack_id.split(":")[1]
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Pool"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", physical), (
        f"physical id {physical!r} is not a user pool id of {ctx.region!r}"
    )
    out = stack_outputs(cf, stack_id)
    arn = f"arn:{partition}:cognito-idp:{ctx.region}:{ctx.account}:userpool/{physical}"
    assert (out["PoolRef"], out["PoolArn"]) == (physical, arn), (
        f"Ref {out['PoolRef']!r} and GetAtt Arn {out['PoolArn']!r}, expected {physical!r}, {arn!r}"
    )

    # The Ref against an independent list by the declared name.
    listed = until(
        lambda: [p["Id"] for p in paginate(cog, "list_user_pools", "UserPools", MaxResults=60)
                 if p["Name"] == pool_name],
        bool,
    )
    assert listed == [physical], f"ListUserPools found {listed!r} named as the stack's pool"

    pool = cog.describe_user_pool(UserPoolId=physical)["UserPool"]
    got = (pool["Name"], pool["Arn"], pool["MfaConfiguration"], "SmsConfiguration" in pool,
           pool["UserPoolTags"].get("sim2real-up-name"))
    assert got == (pool_name, arn, "ON", False, pool_name), f"DescribeUserPool reads {got!r}"

    mfa = cog.get_user_pool_mfa_config(UserPoolId=physical)
    mfa.pop("ResponseMetadata", None)
    got = (mfa.get("MfaConfiguration"), mfa.get("SoftwareTokenMfaConfiguration"),
           "SmsMfaConfiguration" in mfa)
    assert got == ("ON", {"Enabled": True}, False), (
        f"GetUserPoolMfaConfig reads {mfa!r}: expected ON, TOTP enabled and no SmsMfaConfiguration"
    )

    # The use: required MFA with only TOTP makes a password sign-in demand TOTP setup.
    client_id = cog.create_user_pool_client(
        UserPoolId=physical, ClientName=ctx.unique_name("sim2real-xsvc-upmfa-c-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
        GenerateSecret=False,
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: cog.delete_user_pool_client(UserPoolId=physical, ClientId=client_id),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(r"[a-z0-9]{26}", client_id), f"client id {client_id!r} is not a client id"
    username = ctx.unique_name("sim2real-xsvc-upmfa-u-")
    user_password = f"Aa1!{uuid.uuid4().hex}"
    cog.admin_create_user(UserPoolId=physical, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_teardown(
        lambda: cog.admin_delete_user(UserPoolId=physical, Username=username),
        "UserNotFoundException", "ResourceNotFoundException",
    ))
    cog.admin_set_user_password(UserPoolId=physical, Username=username,
                                Password=user_password, Permanent=True)
    auth = cog.admin_initiate_auth(
        UserPoolId=physical, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": user_password},
    )
    got = (auth.get("ChallengeName"), auth.get("ChallengeParameters", {}).get("MFAS_CAN_SETUP"),
           "AuthenticationResult" in auth, bool(auth.get("Session")))
    assert got == ("MFA_SETUP", '["SOFTWARE_TOKEN_MFA"]', False, True), (
        f"password sign-in answered {got!r}: expected an MFA_SETUP challenge offering only TOTP"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: cog.get_user_pool_mfa_config(UserPoolId=physical),
                 timeout_s=_wait_s(ctx, 30.0))
    try:
        gone = cog.get_user_pool_mfa_config(UserPoolId=physical)
    except ClientError as exc:
        message = exc.response["Error"].get("Message") or ""
        got = (exc.response["Error"].get("Code"), physical in message,
               message.replace(physical, "<pool-id>"))
    else:
        raise AssertionError(f"the deleted pool still answers: {gone!r}")
    assert got == ("ResourceNotFoundException", True, "User pool <pool-id> does not exist."), (
        f"the deleted pool's MFA read refused with {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
