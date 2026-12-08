"""deploy-workspaces-connection-alias-read-back-then-stack-delete."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-workspaces-connection-alias-read-back-then-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "workspaces"]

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


# ---- Check-specific: the template, then run(). ----


def _alias_template(connection_string, stack, label):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Alias": {"Type": "AWS::WorkSpaces::ConnectionAlias", "Properties": {
            "ConnectionString": connection_string,
            "Tags": [{"Key": "sim2real", "Value": stack},
                     {"Key": "sim2real-alias-label", "Value": label}],
        }}},
        "Outputs": {
            "AliasRef": {"Value": {"Ref": "Alias"}},
            "AliasIdAtt": {"Value": {"Fn::GetAtt": ["Alias", "AliasId"]}},
            "StateAtt": {"Value": {"Fn::GetAtt": ["Alias", "ConnectionAliasState"]}},
        },
    })


def _aliases_with_string(ws, connection_string):
    """Every alias in the Region whose ConnectionString is ours, read across all pages."""
    found, token = [], None
    while True:
        kw = {"NextToken": token} if token else {}
        page = ws.describe_connection_aliases(Limit=25, **kw)
        found += [a for a in page.get("ConnectionAliases", [])
                  if a.get("ConnectionString") == connection_string]
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation WorkSpaces connection alias reads back through WorkSpaces, then is removed.

    The listed alias carries the template's connection string, tags, Ref and GetAtt values; once the
    stack is deleted WorkSpaces no longer lists or describes it.
    """
    cf = ctx.client("cloudformation")
    ws = ctx.client("workspaces")
    stack = ctx.unique_name("sim2real-cfnwsca-rt-")
    label = ctx.unique_name("label-")
    connection_string = f"{ctx.unique_name('sim2real-wsca-')}.example.com"

    stack_id = create_stack(ctx, cf, stack, _alias_template(connection_string, stack, label))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Alias"
    )["StackResourceDetail"]["PhysicalResourceId"]

    # Ref against an independent read: the unfiltered alias listing, matched by connection string.
    listed = until(lambda: _aliases_with_string(ws, connection_string),
                   lambda rows: len(rows) == 1 and rows[0].get("State") == "CREATED")
    alias = listed[0]
    assert (out["AliasRef"], out["AliasIdAtt"], physical) == (alias["AliasId"],) * 3, (
        f"Ref {out['AliasRef']!r}, GetAtt AliasId {out['AliasIdAtt']!r}, physical id "
        f"{physical!r}; WorkSpaces lists alias id {alias['AliasId']!r}"
    )
    assert alias["AliasId"].startswith("wsca-"), f"alias id shape {alias['AliasId']!r}"
    assert out["StateAtt"] == "CREATED", f"GetAtt ConnectionAliasState {out['StateAtt']!r}"
    assert alias.get("OwnerAccountId") == ctx.account, (
        f"OwnerAccountId is not the stack's account: {len(alias.get('OwnerAccountId') or '')} chars"
    )
    # No directory exists to associate with, so the one association row reads NOT_ASSOCIATED.
    assert alias.get("Associations") == [{"AssociationStatus": "NOT_ASSOCIATED"}], (
        f"new alias associations {alias.get('Associations')!r}"
    )

    # The described alias by id agrees with the listing.
    by_id = ws.describe_connection_aliases(AliasIds=[alias["AliasId"]])["ConnectionAliases"]
    assert [(a["AliasId"], a["ConnectionString"]) for a in by_id] == [
        (alias["AliasId"], connection_string)], f"describe by id {by_id!r}"
    alias_tags = until(
        lambda: {t["Key"]: t.get("Value") for t in
                 ws.describe_tags(ResourceId=alias["AliasId"]).get("TagList", [])},
        lambda t: "sim2real-alias-label" in t,
    )
    # Both template tags read back through WorkSpaces.
    assert alias_tags == {"sim2real": stack, "sim2real-alias-label": label}, (
        f"alias tags {alias_tags!r}"
    )

    delete_stack(cf, stack_id)
    remaining = until(
        lambda: ws.describe_connection_aliases(AliasIds=[alias["AliasId"]])["ConnectionAliases"],
        lambda rows: rows == [], timeout_s=180.0,
    )
    assert remaining == [], f"deleted alias still described: {remaining!r}"
    assert _aliases_with_string(ws, connection_string) == [], "deleted alias still listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
