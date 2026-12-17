"""deploy-package-group-pattern-replacement-onto-a-held-pattern-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-package-group-pattern-replacement-onto-a-held-pattern-rejected"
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


def _template(domain, pattern):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"PackageGroup": {"Type": "AWS::CodeArtifact::PackageGroup", "Properties": {
            "DomainName": domain,
            "Pattern": pattern,
            "Description": "stack-managed group",
        }}},
        "Outputs": {"GroupArn": {"Value": {"Ref": "PackageGroup"}}},
    })


def _identity(group):
    return (group["arn"], group["pattern"], group["createdTime"], group.get("description"))


@tags("axis:rejection", "cap:c2", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A PackageGroup Pattern replacement onto a pattern another group holds is rejected and rolls back.

    Both groups keep their ARN and description; the same update to a free pattern then replaces.
    """
    cf = ctx.client("cloudformation")
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-xsvc-pgc-").lower()
    owned = f"/generic/{ctx.unique_name('pgc-own-').lower()}/*"
    taken = f"/generic/{ctx.unique_name('pgc-taken-').lower()}/*"
    free = f"/generic/{ctx.unique_name('pgc-free-').lower()}/*"

    ca.create_domain(domain=domain, tags=[{"key": "sim2real", "value": domain}])
    ctx.on_cleanup(_teardown(lambda: ca.delete_domain(domain=domain), _NOT_FOUND))
    holder = ca.create_package_group(
        domain=domain, packageGroup=taken, description="held outside the stack",
        tags=[{"key": "sim2real", "value": domain}],
    )["packageGroup"]
    ctx.on_cleanup(_teardown(
        lambda: ca.delete_package_group(domain=domain, packageGroup=taken), _NOT_FOUND))

    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-pgc-"),
                            _template(domain, owned))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    stack_group = ca.describe_package_group(domain=domain, packageGroup=owned)["packageGroup"]
    arn_before = stack_outputs(cf, stack_id)["GroupArn"]
    assert arn_before == stack_group["arn"], f"Ref {arn_before!r} != {stack_group['arn']!r}"

    # The replacement must create a group for `taken`, which already exists: the update fails.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(domain, taken))
    status = wait_stack(cf, stack_id)
    rows = decisive_rows(stack_events(cf, stack_id), "PackageGroup")
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"conflicting update ended {status!r}: {rows!r}"
    assert ("PackageGroup", "UPDATE_FAILED") in rows, f"no UPDATE_FAILED row: {rows!r}"
    reasons = [e.get("ResourceStatusReason") or "" for e in stack_events(cf, stack_id)
               if e["LogicalResourceId"] == "PackageGroup"
               and e["ResourceStatus"] == "UPDATE_FAILED"]
    # The refusal is the handler's AlreadyExists on the held pattern, not some unrelated failure.
    assert (len(reasons) == 1 and f"'{taken}'" in reasons[0]
            and "HandlerErrorCode: AlreadyExists" in reasons[0]), (
        f"UPDATE_FAILED reasons {reasons!r} do not name AlreadyExists on {taken!r}"
    )

    still_owned = ca.describe_package_group(domain=domain, packageGroup=owned)["packageGroup"]
    assert _identity(still_owned) == _identity(stack_group), (
        f"stack group after rollback {_identity(still_owned)!r}, before {_identity(stack_group)!r}"
    )
    still_taken = ca.describe_package_group(domain=domain, packageGroup=taken)["packageGroup"]
    assert _identity(still_taken) == _identity(holder), (
        f"held group after rollback {_identity(still_taken)!r}, before {_identity(holder)!r}"
    )
    assert stack_outputs(cf, stack_id)["GroupArn"] == arn_before, "Ref moved after rollback"

    # Legal neighbour: the same edit to a free pattern replaces the stack's group.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(domain, free))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"free-pattern update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    moved = ca.describe_package_group(domain=domain, packageGroup=free)["packageGroup"]
    assert stack_outputs(cf, stack_id)["GroupArn"] == moved["arn"] != arn_before, (
        f"Ref after the free-pattern update does not name the new group {moved['arn']!r}"
    )
    until_raises(lambda: ca.describe_package_group(domain=domain, packageGroup=owned))
    gone = (_NOT_FOUND, f"Package Group not found not found. Package Group '{owned}' "
                    f"in domain {domain} owned by account {ctx.account} does not exist")
    _expect_error(lambda: ca.describe_package_group(domain=domain, packageGroup=owned), *gone)
    unchanged = ca.describe_package_group(domain=domain, packageGroup=taken)["packageGroup"]
    assert _identity(unchanged) == _identity(holder), f"held group now {_identity(unchanged)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
