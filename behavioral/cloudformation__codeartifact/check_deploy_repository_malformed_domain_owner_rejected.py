"""deploy-repository-malformed-domain-owner-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-repository-malformed-domain-owner-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "codeartifact"]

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


# ---- Check-specific ----

_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


def _store_template(domain, repo, owner):
    """A domain and one repository in it that names ``owner`` as the domain's owner."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Domain": {"Type": "AWS::CodeArtifact::Domain",
                       "Properties": {"DomainName": domain}},
            "Store": {"Type": "AWS::CodeArtifact::Repository", "Properties": {
                "DomainName": {"Fn::GetAtt": ["Domain", "Name"]},
                "DomainOwner": owner,
                "RepositoryName": repo,
            }},
        },
    })


def _store_rows(events):
    """Every (status, reason) row of the Store resource, oldest first."""
    return [(e["ResourceStatus"], e.get("ResourceStatusReason")) for e in events
            if e["LogicalResourceId"] == "Store"]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A repository whose DomainOwner is not a 12-digit account fails to deploy, leaving nothing.

    The same stack naming its own account as DomainOwner deploys and reads that owner back.
    """
    cf = ctx.client("cloudformation")
    ca = ctx.client("codeartifact")

    good_domain = ctx.unique_name("sim2real-ca-badowner-ok-")
    good_repo = ctx.unique_name("sim2real-ca-badowner-ok-store-")
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-ca-badowner-ok-"),
                           _store_template(good_domain, good_repo, {"Ref": "AWS::AccountId"}))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    store = ca.describe_repository(domain=good_domain, repository=good_repo)["repository"]
    got = (store["name"], store["domainName"], store["domainOwner"])
    assert got == (good_repo, good_domain, ctx.account), f"control repository reads {got!r}"

    bad_domain = ctx.unique_name("sim2real-ca-badowner-")
    bad_repo = ctx.unique_name("sim2real-ca-badowner-store-")
    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-ca-badowner-"),
                          _store_template(bad_domain, bad_repo, "twelve-chars"))
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"malformed-owner stack ended {status!r}"
    rows = _store_rows(stack_events(cf, bad_id))
    failed = [reason for state, reason in rows if state == "CREATE_FAILED"]
    assert len(failed) == 1, f"Store rows {[state for state, _ in rows]!r}, want one CREATE_FAILED"
    # Only the handler's structured fields are graded: its error code and the property it names.
    m = _HANDLER_REASON.match(failed[0] or "")
    assert m is not None, f"not a resource-handler failure: {failed[0]!r}"
    graded = (m["code"], "#/DomainOwner:" in m["message"])
    assert graded == ("InvalidRequest", True), f"handler refusal graded {graded!r}"

    # Nothing of the refused stack survives its rollback: neither the repository nor the domain.
    gone = ("ResourceNotFoundException",
            f"Domain not found. Domain '{bad_domain}' owned by account '{ctx.account}' does "
            "not exist.")
    expect_error(lambda: ca.describe_repository(domain=bad_domain, repository=bad_repo), *gone)
    expect_error(lambda: ca.describe_domain(domain=bad_domain), *gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
