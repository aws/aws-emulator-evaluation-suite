"""deploy-ecr-update-adding-taken-repository-name-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-ecr-update-adding-taken-repository-name-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "ecr"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per-stack delete deadline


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


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless with a not-found code."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _template(*names):
    """One ECR repository per name, logical ids Repo0, Repo1, ..."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            f"Repo{i}": {"Type": "AWS::ECR::Repository", "Properties": {"RepositoryName": n}}
            for i, n in enumerate(names)
        },
    })


def _update_and_wait(cf, stack_id, body, timeout_s=300.0):
    """UpdateStack, then poll until LastOperations names this update and the stack is terminal.

    Returns ``(operation id, status)``; a status read before the update is listed never counts.
    """
    op_id = cf.update_stack(StackName=stack_id, TemplateBody=body).get("OperationId")
    assert op_id, "UpdateStack returned no OperationId"
    deadline = time.monotonic() + timeout_s
    while True:
        stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
        ops = [(o["OperationType"], o["OperationId"]) for o in stack.get("LastOperations", [])]
        if ("UPDATE_STACK", op_id) in ops and stack["StackStatus"] in _TERMINAL:
            return op_id, stack["StackStatus"]
        if time.monotonic() > deadline:
            raise AssertionError(f"update not terminal after {timeout_s:.0f}s: "
                                 f"{stack['StackStatus']!r}, LastOperations {ops!r}")
        time.sleep(2)


def _update_validation_errors(cf, stack_id, op_id):
    """``(logical id, type, name, status, mode, reason, path)`` of one update's errors."""
    return sorted(
        (e.get("LogicalResourceId"), e.get("ResourceType"), e.get("ValidationName"),
         e.get("ValidationStatus"), e.get("ValidationFailureMode"), e.get("ValidationStatusReason"),
         e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id,
                          OperationId=op_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


def _not_found(account, name):
    return ("RepositoryNotFoundException",
            f"The repository with name '{name}' does not exist in the registry with id '{account}'")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An update adding a repository whose name ECR already holds is stopped by pre-deployment
    validation before any resource changes; the same update with a free name adds the repository.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/validate-stack-deployments.html
    """
    cf = ctx.client("cloudformation")
    ecr = ctx.client("ecr")
    first = ctx.unique_name("sim2real-xsvc-ecrupd-first-")
    taken = ctx.unique_name("sim2real-xsvc-ecrupd-held-")
    free = ctx.unique_name("sim2real-xsvc-ecrupd-free-")

    held = ecr.create_repository(repositoryName=taken,
                                 tags=[{"Key": "sim2real", "Value": taken}])["repository"]
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository(repositoryName=taken, force=True),
                             "RepositoryNotFoundException"))

    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-ecrupd-"), _template(first))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    original = ecr.describe_repositories(repositoryNames=[first])["repositories"][0]

    # The one thing broken: the added repository's name is one ECR already holds.
    before = len(stack_events(cf, stack_id))
    op_id, status = _update_and_wait(cf, stack_id, _template(first, taken))
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"conflicting update ended {status!r}"
    found = _update_validation_errors(cf, stack_id, op_id)
    want = [("Repo1", "AWS::ECR::Repository", "NAME_CONFLICT_VALIDATION", "FAILED", "FAIL",
             f"Resource of type 'AWS::ECR::Repository' with identifier '{taken}' already exists.",
             "/Resources/Repo1")]
    assert found == want, f"validation errors of the update: expected {want!r}, got {found!r}"
    touched = [(e["LogicalResourceId"], e["ResourceStatus"])
               for e in stack_events(cf, stack_id)[before:]
               if e["LogicalResourceId"] in ("Repo0", "Repo1")]
    assert touched == [], f"validation must stop the update before any resource: {touched!r}"
    resources = sorted(r["LogicalResourceId"] for r in paginate(
        cf, "list_stack_resources", "StackResourceSummaries", StackName=stack_id))
    assert resources == ["Repo0"], f"stack resources after the refused update: {resources!r}"
    held_now = ecr.describe_repositories(repositoryNames=[taken])["repositories"][0]
    held_tags = ecr.list_tags_for_resource(resourceArn=held["repositoryArn"])["tags"]
    assert (held_now["createdAt"], held_tags) == (
        held["createdAt"], [{"Key": "sim2real", "Value": taken}]), (
        f"the held repository must be left as ECR created it: {held_now!r} tags {held_tags!r}"
    )

    # Positive control: the identical update with a name ECR does not hold.
    op_id, status = _update_and_wait(cf, stack_id, _template(first, free))
    assert status == "UPDATE_COMPLETE", f"free-name update ended {status!r}"
    assert _update_validation_errors(cf, stack_id, op_id) == [], (
        "the free-name update failed validation"
    )
    added = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Repo1")
    assert added["StackResourceDetail"]["PhysicalResourceId"] == free, f"Repo1: {added!r}"
    names = {r["repositoryName"] for r in paginate(ecr, "describe_repositories", "repositories")}
    assert {first, free, taken} <= names, f"DescribeRepositories lacks one of the three: {names!r}"
    still = ecr.describe_repositories(repositoryNames=[first])["repositories"][0]
    assert still["createdAt"] == original["createdAt"], (
        f"the first repository must be untouched: {original['createdAt']!r} -> "
        f"{still['createdAt']!r}"
    )

    # Deleting the stack removes its own repositories and leaves the held one.
    delete_stack(cf, stack_id)
    for gone in (first, free):
        expect_error(lambda n=gone: ecr.describe_repositories(repositoryNames=[n]),
                     *_not_found(ctx.account, gone))
    left = ecr.describe_repositories(repositoryNames=[taken])["repositories"]
    assert [r["repositoryName"] for r in left] == [taken], f"held repository after delete: {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
