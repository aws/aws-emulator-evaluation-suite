"""deploy-route53profiles-profile-template-arn-is-ignored-for-the-service-assigned-arn."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-route53profiles-profile-template-arn-is-ignored-for-the-service-assigned-arn"
GROUP = "deploy"
SERVICES = ["cloudformation", "route53profiles"]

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


# ---- Check-specific: the template, then run(). ----

def _unfound(pid):
    return "ResourceNotFoundException", f'[RSLVR-05007] Can\'t find the resource with ID "{pid}".'


def _profile_doc(name, arn=None):
    props = {"Name": name}
    if arn is not None:
        props["Arn"] = arn
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Zone": {"Type": "AWS::Route53Profiles::Profile", "Properties": props}},
        "Outputs": {"Pid": {"Value": {"Ref": "Zone"}},
                    "Parn": {"Value": {"Fn::GetAtt": ["Zone", "Arn"]}}},
    })


def _named(r53p, name):
    return sorted((p["Id"], p["Arn"]) for p in paginate(r53p, "list_profiles", "ProfileSummaries")
                  if p["Name"] == name)


def _deployed(ctx, cf, body):
    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnr53p-arn-"), body)
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    assert out["Pid"].startswith("rp-"), f"profile Ref is not a profile id: {out['Pid']!r}"
    return stack_id, out


def _stack_tag(r53p, arn):
    return r53p.list_tags_for_resource(ResourceArn=arn)["Tags"].get("sim2real")


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A template Arn on a Route 53 profile does not set it: the service assigns the profile's ARN.

    A second profile templated with the first one's ARN gets its own, which GetAtt, GetProfile and
    ListProfiles report, and the first profile keeps its ARN and tags.
    """
    cf = ctx.client("cloudformation")
    r53p = ctx.client("route53profiles")
    first_name = ctx.unique_name("sim2real-r53p-arnown-")
    second_name = ctx.unique_name("sim2real-r53p-arnasked-")

    first_stack, first = _deployed(ctx, cf, _profile_doc(first_name))
    partition = first_stack.split(":")[1]
    prefix = f"arn:{partition}:route53profiles:{ctx.region}:{ctx.account}:profile/"
    assert first["Parn"] == prefix + first["Pid"], f"first GetAtt Arn {first['Parn']!r}"

    # The second template asks for an ARN the service already gave the first profile.
    second_stack, second = _deployed(ctx, cf, _profile_doc(second_name, first["Parn"]))
    want = prefix + second["Pid"]
    assert second["Pid"] != first["Pid"] and second["Parn"] == want, (
        f"second profile Ref {second['Pid']!r}, GetAtt Arn {second['Parn']!r}, expected {want!r}"
    )
    got = r53p.get_profile(ProfileId=second["Pid"])["Profile"]
    assert (got["Name"], got["Arn"]) == (second_name, want), f"GetProfile reads {got!r}"
    listed = until(lambda: _named(r53p, second_name), bool)
    assert listed == [(second["Pid"], want)], f"ListProfiles under the second name: {listed!r}"

    # The first profile is untouched: same ARN, tagged by its own stack only.
    kept = r53p.get_profile(ProfileId=first["Pid"])["Profile"]
    assert (kept["Name"], kept["Arn"]) == (first_name, first["Parn"]), f"first reads {kept!r}"
    first_stack_name = cf.describe_stacks(StackName=first_stack)["Stacks"][0]["StackName"]
    second_stack_name = cf.describe_stacks(StackName=second_stack)["Stacks"][0]["StackName"]
    owners = until(lambda: {"first": _stack_tag(r53p, first["Parn"]),
                            "second": _stack_tag(r53p, want)},
                   lambda o: None not in o.values())
    assert owners == {"first": first_stack_name, "second": second_stack_name}, (
        f"sim2real stack tags {owners!r}"
    )

    delete_stack(cf, second_stack)
    until_raises(lambda: r53p.get_profile(ProfileId=second["Pid"]))
    expect_error(lambda: r53p.get_profile(ProfileId=second["Pid"]), *_unfound(second["Pid"]))
    assert r53p.get_profile(ProfileId=first["Pid"])["Profile"]["Arn"] == first["Parn"], (
        "deleting the second profile's stack touched the first profile"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
