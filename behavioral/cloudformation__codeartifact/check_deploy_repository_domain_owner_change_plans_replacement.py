"""deploy-repository-domain-owner-change-plans-replacement."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-repository-domain-owner-change-plans-replacement"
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


# ---- Check-specific ----


def _store_template(domain, repo, description, pin_owner):
    """A domain and one repository in it; ``pin_owner`` names the stack's own account as owner."""
    store = {
        "DomainName": {"Fn::GetAtt": ["Domain", "Name"]},
        "RepositoryName": repo,
        "Description": description,
    }
    if pin_owner:
        store["DomainOwner"] = {"Ref": "AWS::AccountId"}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Domain": {"Type": "AWS::CodeArtifact::Domain",
                       "Properties": {"DomainName": domain}},
            "Store": {"Type": "AWS::CodeArtifact::Repository", "Properties": store},
        },
        "Outputs": {"StoreArn": {"Value": {"Ref": "Store"}}},
    })


def _plan(ctx, cf, stack_id, template):
    """Create an UPDATE change set, wait for it to be ready, return (id, the Store change)."""
    name = ctx.unique_name("sim2real-ca-owner-cs-")
    cs_id = cf.create_change_set(
        StackName=stack_id, ChangeSetName=name, ChangeSetType="UPDATE", TemplateBody=template,
    )["Id"]
    deadline = time.monotonic() + 120
    while True:
        cs = cf.describe_change_set(ChangeSetName=cs_id)
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r} after 120s")
        time.sleep(2)
    assert cs["Status"] == "CREATE_COMPLETE", f"change set ended {cs['Status']!r}"
    changes = [c["ResourceChange"] for c in cs["Changes"]]
    assert [c["LogicalResourceId"] for c in changes] == ["Store"], (
        f"change set touches {[c['LogicalResourceId'] for c in changes]!r}, expected ['Store']"
    )
    return cs_id, changes[0]


def _property_rows(change):
    """Sorted (property, RequiresRecreation) for each property-level detail of a change."""
    return sorted(
        (d["Target"]["Name"], d["Target"]["RequiresRecreation"])
        for d in change["Details"] if d["Target"]["Attribute"] == "Properties"
    )


def _describe_store(ca, domain, repo):
    return ca.describe_repository(domain=domain, repository=repo)["repository"]


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Setting DomainOwner on a deployed CodeArtifact repository plans a replacement (create-only).

    A Description edit plans an in-place Modify, applies to the same repository, and the stack
    delete removes it.
    """
    cf = ctx.client("cloudformation")
    ca = ctx.client("codeartifact")
    stack = ctx.unique_name("sim2real-ca-owner-")
    domain = ctx.unique_name("sim2real-ca-owner-")
    repo = ctx.unique_name("sim2real-ca-owner-store-")

    stack_id = create_stack(ctx, cf, stack, _store_template(domain, repo, "first words", False))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    partition = stack_id.split(":")[1]
    arn = f"arn:{partition}:codeartifact:{ctx.region}:{ctx.account}:repository/{domain}/{repo}"
    listed = [r["arn"] for r in paginate(ca, "list_repositories_in_domain", "repositories",
                                         domain=domain)]
    assert listed == [arn], f"domain lists {listed!r}, expected [{arn!r}]"
    assert stack_outputs(cf, stack_id)["StoreArn"] == arn, "Ref of the repository is not its ARN"
    before = _describe_store(ca, domain, repo)
    got = (before["arn"], before["domainOwner"], before["description"])
    assert got == (arn, ctx.account, "first words"), f"repository reads {got!r}"

    # Adding DomainOwner, even naming the owner the repository already has, is a create-only change.
    owner_cs, owner_change = _plan(ctx, cf, stack_id,
                                   _store_template(domain, repo, "first words", True))
    plan = (owner_change["Action"], owner_change["Replacement"], _property_rows(owner_change))
    assert plan == ("Modify", "True", [("DomainOwner", "Always")]), (
        f"DomainOwner change plans {plan!r}"
    )
    cf.delete_change_set(ChangeSetName=owner_cs)

    # The twin: an updatable property plans in place, and executing it keeps the same repository.
    desc_cs, desc_change = _plan(ctx, cf, stack_id,
                                 _store_template(domain, repo, "second words", False))
    plan = (desc_change["Action"], desc_change["Replacement"], _property_rows(desc_change))
    assert plan == ("Modify", "False", [("Description", "Never")]), (
        f"Description change plans {plan!r}"
    )
    cf.execute_change_set(ChangeSetName=desc_cs)
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"in-place update ended {status!r}"
    after = _describe_store(ca, domain, repo)
    got = (after["arn"], after["createdTime"], after["description"])
    want = (arn, before["createdTime"], "second words")
    assert got == want, f"after the in-place update the repository reads {got!r}, want {want!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: _describe_store(ca, domain, repo))
    gone = ("ResourceNotFoundException",
            f"Domain not found. Domain '{domain}' owned by account '{ctx.account}' does not exist.")
    expect_error(lambda: _describe_store(ca, domain, repo), *gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
