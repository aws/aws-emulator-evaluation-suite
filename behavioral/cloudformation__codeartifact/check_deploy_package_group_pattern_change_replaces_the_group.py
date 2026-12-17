"""deploy-package-group-pattern-change-replaces-the-group."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-package-group-pattern-change-replaces-the-group"
GROUP = "deploy"
SERVICES = ["cloudformation", "codeartifact"]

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

    Grade the error afterwards with _expect_error; a success past the deadline fails.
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


def _expect_error(fn, code, message, undo=None):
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


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


# ---- Check-specific: the template, then run(). ----

_NOT_FOUND = "ResourceNotFoundException"


def _template(domain, pattern, description):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"PackageGroup": {"Type": "AWS::CodeArtifact::PackageGroup", "Properties": {
            "DomainName": domain,
            "Pattern": pattern,
            "Description": description,
            "ContactInfo": "release-owners@example.com",
        }}},
        "Outputs": {"GroupArn": {"Value": {"Ref": "PackageGroup"}}},
    })


def _planned_change(cf, stack_id, name, template):
    """Create an UPDATE change set, wait for it, and return its one ResourceChange."""
    change_set_id = cf.create_change_set(
        StackName=stack_id, ChangeSetName=name, ChangeSetType="UPDATE", TemplateBody=template,
    )["Id"]
    deadline = time.monotonic() + 120.0
    while True:
        change_set = cf.describe_change_set(ChangeSetName=change_set_id)
        if change_set["Status"] in ("CREATE_COMPLETE", "FAILED"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {change_set['Status']!r} after 120s")
        time.sleep(2)
    assert change_set["Status"] == "CREATE_COMPLETE", (
        f"change set ended {change_set['Status']!r}: {change_set.get('StatusReason')!r}"
    )
    changes = change_set["Changes"]
    assert len(changes) == 1, f"expected one planned change, got {changes!r}"
    return change_set_id, changes[0]["ResourceChange"]


def _recreation(change, prop):
    """RequiresRecreation of each Details row targeting property ``prop``."""
    return [d["Target"].get("RequiresRecreation") for d in change.get("Details", [])
            if d["Target"].get("Name") == prop]


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing a CloudFormation PackageGroup's Pattern replaces the group, a Description edit doesn't.

    The change set plans Replacement True for Pattern; the update mints a new ARN, carries the
    other properties over and leaves the old pattern ResourceNotFoundException.
    """
    cf = ctx.client("cloudformation")
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-xsvc-pgr-").lower()
    first = f"/generic/{ctx.unique_name('pgr-a-').lower()}/*"
    second = f"/generic/{ctx.unique_name('pgr-b-').lower()}/*"

    ca.create_domain(domain=domain, tags=[{"key": "sim2real", "value": domain}])
    ctx.on_cleanup(_teardown(lambda: ca.delete_domain(domain=domain), _NOT_FOUND))

    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-pgr-"),
                            _template(domain, first, "release artifacts"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    original = ca.describe_package_group(domain=domain, packageGroup=first)["packageGroup"]
    arn_before = stack_outputs(cf, stack_id)["GroupArn"]
    assert arn_before == original["arn"], f"Ref {arn_before!r} != group ARN {original['arn']!r}"

    # A Description-only edit is planned in place: same ARN, same creation time afterwards.
    in_place = _template(domain, first, "release artifacts, signed")
    cs_id, change = _planned_change(cf, stack_id, "sim2real-description", in_place)
    planned = (change["Action"], change["LogicalResourceId"], change["Replacement"])
    assert planned == ("Modify", "PackageGroup", "False"), f"description edit planned {planned!r}"
    assert _recreation(change, "Description") == ["Never"], f"description change {change!r}"
    cf.execute_change_set(ChangeSetName=cs_id)
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"description update ended {status!r}"
    edited = ca.describe_package_group(domain=domain, packageGroup=first)["packageGroup"]
    kept = (edited["arn"], edited["createdTime"], edited["description"])
    assert kept == (original["arn"], original["createdTime"], "release artifacts, signed"), (
        f"after the description edit the group reads {kept!r}"
    )

    # A Pattern edit is planned as a replacement, because Pattern is create-only.
    replacing = _template(domain, second, "release artifacts, signed")
    cs_id, change = _planned_change(cf, stack_id, "sim2real-pattern", replacing)
    planned = (change["Action"], change["LogicalResourceId"], change["Replacement"])
    assert planned == ("Modify", "PackageGroup", "True"), f"pattern edit planned {planned!r}"
    assert _recreation(change, "Pattern") == ["Always"], f"pattern change {change!r}"
    cf.execute_change_set(ChangeSetName=cs_id)
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"pattern update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )

    arn_after = stack_outputs(cf, stack_id)["GroupArn"]
    replacement = ca.describe_package_group(domain=domain, packageGroup=second)["packageGroup"]
    assert arn_after == replacement["arn"] != arn_before, (
        f"Ref after replacement {arn_after!r}, new group ARN {replacement['arn']!r}, "
        f"old ARN {arn_before!r}"
    )
    carried = (replacement["pattern"], replacement["description"], replacement["contactInfo"])
    assert carried == (second, "release artifacts, signed", "release-owners@example.com"), (
        f"replacement group reads {carried!r}"
    )
    until_raises(lambda: ca.describe_package_group(domain=domain, packageGroup=first))
    gone = (_NOT_FOUND, f"Package Group not found not found. Package Group '{first}' "
                    f"in domain {domain} owned by account {ctx.account} does not exist")
    _expect_error(lambda: ca.describe_package_group(domain=domain, packageGroup=first), *gone)

    delete_stack(cf, stack_id)
    until_raises(lambda: ca.describe_package_group(domain=domain, packageGroup=second))
    gone = (_NOT_FOUND, f"Package Group not found not found. Package Group '{second}' "
                    f"in domain {domain} owned by account {ctx.account} does not exist")
    _expect_error(lambda: ca.describe_package_group(domain=domain, packageGroup=second), *gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
