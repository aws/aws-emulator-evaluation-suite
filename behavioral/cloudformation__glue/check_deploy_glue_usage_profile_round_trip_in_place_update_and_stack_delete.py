"""deploy-glue-usage-profile-round-trip-in-place-update-and-stack-delete."""
from __future__ import annotations

import json
import time
from datetime import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-glue-usage-profile-round-trip-in-place-update-and-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "glue"]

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


def _profile_missing(name):
    return ("EntityNotFoundException", f"UsageProfile {name} does not exists")


def _limits(max_workers):
    return {"JobConfiguration": {
        "workerType": {"DefaultValue": "G.1X", "AllowedValues": ["G.1X", "G.2X"]},
        "numberOfWorkers": {"DefaultValue": "4", "MinValue": "2", "MaxValue": str(max_workers)},
    }}


def _profile_template(name, description, max_workers):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Profile": {"Type": "AWS::Glue::UsageProfile", "Properties": {
            "Name": name,
            "Description": description,
            "Configuration": _limits(max_workers),
            "Tags": [{"Key": "sim2real-profile", "Value": name}],
        }}},
        "Outputs": {"ProfileRef": {"Value": {"Ref": "Profile"}},
                    "CreatedOn": {"Value": {"Fn::GetAtt": ["Profile", "CreatedOn"]}}},
    })


def _normalised(configuration):
    """The configuration with each AllowedValues list sorted (the type declares it unordered)."""
    out = {}
    for block, params in configuration.items():
        out[block] = {
            p: {k: sorted(v) if k == "AllowedValues" else v for k, v in spec.items()}
            for p, spec in params.items()
        }
    return out


def _listed_profiles(glue, name):
    return [p["Name"] for p in paginate(glue, "list_usage_profiles", "Profiles")
            if p["Name"] == name]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's Glue usage profile reads back through GetUsageProfile with its limits and tags.

    An in-place update changes the same profile's description and worker ceiling; deleting the
    stack removes it.
    """
    cf = ctx.client("cloudformation")
    glue = ctx.client("glue")
    stack = ctx.unique_name("sim2real-cfnup-rt-")
    name = ctx.unique_name("sim2real-cfnup-rt-p-")

    stack_id = create_stack(ctx, cf, stack, _profile_template(name, "nightly-batch-limits", 10))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    arn = f"arn:{partition}:glue:{ctx.region}:{ctx.account}:usageProfile/{name}"

    # Ref is the profile name, found by an independent paginated listing.
    listed = until(lambda: _listed_profiles(glue, name), bool)
    assert (out["ProfileRef"], listed) == (name, [name]), (
        f"Ref {out['ProfileRef']!r}, ListUsageProfiles {listed!r}, expected {name!r}"
    )
    got = glue.get_usage_profile(Name=name)
    view = (got["Name"], got.get("Description"), _normalised(got.get("Configuration", {})))
    want = (name, "nightly-batch-limits", _normalised(_limits(10)))
    assert view == want, f"GetUsageProfile reads {view!r}, expected {want!r}"
    created = got["CreatedOn"]
    # The read-only CreatedOn attribute is the instant GetUsageProfile reports.
    stamp = datetime.fromisoformat(out["CreatedOn"].replace("Z", "+00:00"))
    assert stamp == created, f"GetAtt CreatedOn {out['CreatedOn']!r}, GetUsageProfile {created!r}"

    profile_tags = until(lambda: glue.get_tags(ResourceArn=arn).get("Tags", {}),
                         lambda t: "sim2real-profile" in t)
    # The type declares CloudFormation system tags, so the stack's identity is tagged too.
    want_tags = {"sim2real": stack, "sim2real-profile": name,
                 "aws:cloudformation:stack-name": stack,
                 "aws:cloudformation:stack-id": stack_id,
                 "aws:cloudformation:logical-id": "Profile"}
    assert profile_tags == want_tags, (
        f"GetTags on the profile ARN reads {profile_tags!r}"
    )

    # Description and Configuration update without interruption: same CreatedOn, new values.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_profile_template(name, "nightly-batch-limits-v2", 20))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"in-place update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    got = glue.get_usage_profile(Name=name)
    view = (got.get("Description"), _normalised(got.get("Configuration", {})), got["CreatedOn"])
    want = ("nightly-batch-limits-v2", _normalised(_limits(20)), created)
    assert view == want, f"after the update GetUsageProfile reads {view!r}, expected {want!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: glue.get_usage_profile(Name=name))
    expect_error(lambda: glue.get_usage_profile(Name=name), *_profile_missing(name))
    listed = until(lambda: _listed_profiles(glue, name), lambda r: r == [])
    assert listed == [], f"the deleted profile still lists: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
