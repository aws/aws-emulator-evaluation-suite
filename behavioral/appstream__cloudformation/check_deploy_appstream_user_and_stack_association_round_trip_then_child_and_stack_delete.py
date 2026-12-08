"""deploy-appstream-user-and-stack-association-round-trip-then-child-and-stack-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-appstream-user-and-stack-association-round-trip-then-child-and-stack-delete"
GROUP = "deploy"
SERVICES = ["appstream", "cloudformation"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per-stack delete deadline, seconds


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


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


# ---- Check-specific: the template, then run(). ----

def _template(app_stack, user, with_association=True):
    resources = {
        "AppStack": {"Type": "AWS::AppStream::Stack", "Properties": {"Name": app_stack}},
        "PoolUser": {"Type": "AWS::AppStream::User", "Properties": {
            "UserName": user,
            "AuthenticationType": "USERPOOL",
            "FirstName": "Mary",
            "LastName": "Major",
            "MessageAction": "SUPPRESS",
        }},
    }
    if with_association:
        resources["Association"] = {"Type": "AWS::AppStream::StackUserAssociation", "Properties": {
            "StackName": {"Ref": "AppStack"},
            "UserName": user,
            "AuthenticationType": "USERPOOL",
            "SendEmailNotification": False,
        }, "DependsOn": "PoolUser"}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": {"UserRef": {"Value": {"Ref": "PoolUser"}},
                                   "UserArn": {"Value": {"Fn::GetAtt": ["PoolUser", "Arn"]}}}})


def _own_users(appstream, user):
    return [u for u in paginate(appstream, "describe_users", "Users", AuthenticationType="USERPOOL")
            if u["UserName"] == user]


def _associated(appstream, app_stack):
    rows = paginate(appstream, "describe_user_stack_associations", "UserStackAssociations",
                    StackName=app_stack)
    return sorted((r["StackName"], r["UserName"], r["AuthenticationType"]) for r in rows)


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation AppStream user-pool user reads back through DescribeUsers and is assignable.

    Its names, Ref and Arn match; its stack association lists until an update drops it, and deleting
    the stack removes the user from the user pool.
    """
    cf = ctx.client("cloudformation")
    appstream = ctx.client("appstream")
    cfn_name = ctx.unique_name("sim2real-cfnasusr-")
    app_stack = ctx.unique_name("sim2real-asusr-stk-")
    user = f"{ctx.unique_name('sim2real-asusr-')}@example.com"

    stack_id = create_stack(ctx, cf, cfn_name, _template(app_stack, user))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    assert out["UserRef"] == f"{user}|USERPOOL", f"user Ref {out['UserRef']!r}"

    own = until(lambda: _own_users(appstream, user), bool)
    assert len(own) == 1, f"DescribeUsers lists {len(own)} users with our name"
    view = {k: own[0].get(k) for k in ("FirstName", "LastName", "AuthenticationType", "Enabled")}
    want = {"FirstName": "Mary", "LastName": "Major", "AuthenticationType": "USERPOOL",
            "Enabled": True}
    assert view == want, f"user reads {view!r}, expected {want!r}"
    assert out["UserArn"] == own[0]["Arn"], "GetAtt Arn differs from the DescribeUsers Arn"
    partition = stack_id.split(":")[1]
    arn_shape = (rf"arn:{partition}:appstream:{re.escape(ctx.region)}:{ctx.account}"
                 r":user/userpool/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
    assert re.fullmatch(arn_shape, own[0]["Arn"]), "user Arn is not user/userpool/<uuid> here"

    pair = [(app_stack, user, "USERPOOL")]
    got = until(lambda: _associated(appstream, app_stack), bool)
    assert got == pair, f"stack associations {got!r}, expected {pair!r}"

    # Child before parent: dropping the association leaves the user in the pool.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(app_stack, user, False))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"association-dropping update ended {status!r}"
    got = until(lambda: _associated(appstream, app_stack), lambda r: r == [])
    still = _own_users(appstream, user)
    assert [u["Arn"] for u in still] == [own[0]["Arn"]], "the user left with its association"

    delete_stack(cf, stack_id)
    gone = until(lambda: _own_users(appstream, user), lambda r: r == [])
    assert gone == [], f"deleted user still listed: {len(gone)}"
    dead = _refusal(lambda: appstream.disable_user(UserName=user, AuthenticationType="USERPOOL"))
    dead = (dead[0], masked(dead[1], ctx.account))
    want_dead = ("ResourceNotFoundException",
                 "User does not exist. (Service: AWSCognitoIdentityProvider; Status Code: 400; "
                 "Error Code: UserNotFoundException; Request ID: <id>; Proxy: null)")
    assert dead == want_dead, f"DisableUser on the deleted user {dead!r}, expected {want_dead!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
