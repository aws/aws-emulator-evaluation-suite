"""deploy-route53profiles-profile-round-trip-tag-update-then-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-route53profiles-profile-round-trip-tag-update-then-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "route53profiles"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per-stack delete deadline, in seconds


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


def _bounded(ctx, timeout_s):
    """timeout_s, cut to the time the runner has left less 10 s, so the wait fails first."""
    left = ctx.time_left()
    return timeout_s if left is None else max(1.0, min(timeout_s, left - 10.0))


def until_raises(ctx, fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_not_found; a success past the deadline fails.
    """
    timeout_s = _bounded(ctx, timeout_s)
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(ctx, fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    timeout_s = _bounded(ctx, timeout_s)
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


# The not-found message as AWS words it, with the id the read asked for written ``<id>``.
_ID_NOT_FOUND = '[RSLVR-05007] Can\'t find the resource with ID "<id>".'


def expect_not_found(fn, resource_id, message):
    """Assert ``fn()`` raises ResourceNotFoundException with ``message``, ``resource_id`` written ``<id>``.

    The compared text holds no per-run value, yet the message must still name the id that was read.
    """
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err.get("Code"), (err.get("Message") or "").replace(resource_id, "<id>"))
        assert got == ("ResourceNotFoundException", message), (
            f"expected ('ResourceNotFoundException', {message!r}), got {got!r}"
        )
        return
    raise AssertionError(f"expected ResourceNotFoundException but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----


def _profile_template(profile_name, purpose):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"DnsProfile": {"Type": "AWS::Route53Profiles::Profile", "Properties": {
            "Name": profile_name,
            "Tags": [{"Key": "sim2real-purpose", "Value": purpose}],
        }}},
        "Outputs": {
            "ProfileRef": {"Value": {"Ref": "DnsProfile"}},
            "ProfileArn": {"Value": {"Fn::GetAtt": ["DnsProfile", "Arn"]}},
            "ProfileShare": {"Value": {"Fn::GetAtt": ["DnsProfile", "ShareStatus"]}},
        },
    })


def _profiles_named(r53p, name):
    return [(p["Id"], p["Arn"]) for p in paginate(r53p, "list_profiles", "ProfileSummaries")
            if p["Name"] == name]


def _user_tags(r53p, arn):
    found = r53p.list_tags_for_resource(ResourceArn=arn)["Tags"]
    return {k: v for k, v in found.items() if not k.startswith("aws:")}


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation Route 53 profile reads back through Route 53 Profiles with its name and tags.

    Ref, Arn and ShareStatus match the service; a tag update applies in place to the same profile,
    and deleting the stack leaves GetProfile answering not found.
    """
    cf = ctx.client("cloudformation")
    r53p = ctx.client("route53profiles")
    stack = ctx.unique_name("sim2real-cfnr53p-prof-")
    profile_name = ctx.unique_name("sim2real-cfnr53p-p-")

    stack_id = create_stack(ctx, cf, stack, _profile_template(profile_name, "initial"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    profile_id = out["ProfileRef"]
    want_arn = f"arn:{partition}:route53profiles:{ctx.region}:{ctx.account}:profile/{profile_id}"

    # The Ref must be the one profile ListProfiles shows under the templated name.
    listed = until(ctx, lambda: _profiles_named(r53p, profile_name), bool)
    assert listed == [(profile_id, want_arn)], (
        f"ListProfiles under the templated name shows {len(listed)} profile(s) {listed!r}, "
        f"expected only the Ref with ARN {want_arn!r}"
    )
    profile = r53p.get_profile(ProfileId=profile_id)["Profile"]
    seen = {k: profile.get(k) for k in ("Id", "Name", "Arn", "OwnerId", "Status", "ShareStatus")}
    want = {"Id": profile_id, "Name": profile_name, "Arn": want_arn, "OwnerId": ctx.account,
            "Status": "COMPLETE", "ShareStatus": "NOT_SHARED"}
    assert seen == want, f"GetProfile reads {seen!r}, expected {want!r}"
    assert (out["ProfileArn"], out["ProfileShare"]) == (want_arn, "NOT_SHARED"), (
        f"GetAtt Arn/ShareStatus {out['ProfileArn']!r}/{out['ProfileShare']!r}"
    )
    first = until(ctx, lambda: _user_tags(r53p, want_arn), lambda t: "sim2real-purpose" in t)
    assert first == {"sim2real": stack, "sim2real-purpose": "initial"}, (
        f"profile tags read {first!r}"
    )

    # Tags update without replacement: the same profile id carries the new value.
    cf.update_stack(StackName=stack_id, TemplateBody=_profile_template(profile_name, "revised"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"tag update ended {status!r}"
    assert stack_outputs(cf, stack_id)["ProfileRef"] == profile_id, "the tag update replaced it"
    second = until(ctx, lambda: _user_tags(r53p, want_arn),
                   lambda t: t.get("sim2real-purpose") == "revised")
    assert second == {"sim2real": stack, "sim2real-purpose": "revised"}, (
        f"profile tags after the update read {second!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(ctx, lambda: r53p.get_profile(ProfileId=profile_id))
    expect_not_found(lambda: r53p.get_profile(ProfileId=profile_id), profile_id, _ID_NOT_FOUND)
    gone = until(ctx, lambda: _profiles_named(r53p, profile_name), lambda r: r == [])
    assert gone == [], f"ListProfiles still shows {len(gone)} profile(s) under the name"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
