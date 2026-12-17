"""deploy-firewall-domain-list-template-id-ignored-service-mints-id."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-firewall-domain-list-template-id-ignored-service-mints-id"
GROUP = "deploy"
SERVICES = ["cloudformation", "route53resolver"]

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


# ---- Check-specific: the template, then run(). ----

_TRACE = re.compile(r'Trace Id: "[^"]*"')
# A well-formed domain list id the template asks for; the service never takes it.
_ASKED_ID = "rslvr-fdl-0123456789abcdef"
_DOMAIN = "blocked.example.com."


def _not_found(list_id):
    return ("ResourceNotFoundException",
            f'[RSLVR-02025] Can’t find the resource with ID "{list_id}". Trace Id: "<trace>"')


def _template(list_name):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"List": {"Type": "AWS::Route53Resolver::FirewallDomainList", "Properties": {
            "Name": list_name,
            "Id": _ASKED_ID,
            "Domains": [_DOMAIN],
            "Tags": [{"Key": "sim2real-domain-list", "Value": list_name}],
        }}},
        "Outputs": {
            "ListRef": {"Value": {"Ref": "List"}},
            "ListId": {"Value": {"Fn::GetAtt": ["List", "Id"]}},
            "ListArn": {"Value": {"Fn::GetAtt": ["List", "Arn"]}},
        },
    })



def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` where a failed delete raises unless the code is not-found."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _read_error(fn):
    """(code, message with the trace id masked) of the ClientError ``fn()`` raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), _TRACE.sub('Trace Id: "<trace>"', err.get("Message", ""))
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


def _own_lists(r53r, name):
    rows = paginate(r53r, "list_firewall_domain_lists", "FirewallDomainLists")
    return [d["Id"] for d in rows if d.get("Name") == name]


@tags("axis:happy-path", "cap:c4", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A FirewallDomainList's Id is read-only: a template's Id is not used, the service mints one.

    Ref and GetAtt Id equal the listed list's id; the asked-for id answers ResourceNotFoundException.
    """
    cf = ctx.client("cloudformation")
    r53r = ctx.client("route53resolver")
    stack = ctx.unique_name("sim2real-xsvc-fdl-id-")
    name = ctx.unique_name("sim2real-xsvc-fdl-id-l-")

    stack_id = create_stack(ctx, cf, stack, _template(name))

    def delete_minted():
        """The stack delete leaves the service-minted list, so delete each list by its name."""
        for list_id in _own_lists(r53r, name):
            _teardown(lambda i=list_id: r53r.delete_firewall_domain_list(FirewallDomainListId=i),
                      "ResourceNotFoundException")()

    ctx.on_cleanup(delete_minted)
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    listed = until(lambda: _own_lists(r53r, name), bool)
    assert listed == [out["ListRef"]], f"ListFirewallDomainLists ids {listed!r}, Ref {out['ListRef']!r}"
    minted = listed[0]
    assert minted.startswith("rslvr-fdl-") and minted != _ASKED_ID, (
        f"domain list id {minted!r}: expected a service-minted rslvr-fdl- id, not {_ASKED_ID!r}"
    )
    assert out["ListId"] == minted, f"GetAtt Id {out['ListId']!r}, listed id {minted!r}"

    partition = stack_id.split(":")[1]
    arn = f"arn:{partition}:route53resolver:{ctx.region}:{ctx.account}:firewall-domain-list/{minted}"
    got = r53r.get_firewall_domain_list(FirewallDomainListId=minted)["FirewallDomainList"]
    seen = (got["Id"], got["Name"], got["Arn"], out["ListArn"])
    assert seen == (minted, name, arn, arn), f"domain list (Id, Name, Arn, GetAtt Arn) {seen!r}"
    domains = paginate(r53r, "list_firewall_domains", "Domains", FirewallDomainListId=minted)
    assert domains == [_DOMAIN], f"the minted list holds {domains!r}, expected {[_DOMAIN]!r}"
    err = _read_error(lambda: r53r.get_firewall_domain_list(FirewallDomainListId=_ASKED_ID))
    assert err == _not_found(_ASKED_ID), f"asked-for id read {err!r}"

    # The stack's delete handler acts on the template's Id, so the minted resource is deleted
    # through its own API first; the stack delete then completes with nothing left to remove.
    r53r.delete_firewall_domain_list(FirewallDomainListId=minted)
    until_raises(lambda: r53r.get_firewall_domain_list(FirewallDomainListId=minted))
    err = _read_error(lambda: r53r.get_firewall_domain_list(FirewallDomainListId=minted))
    assert err == _not_found(minted), f"deleted list read {err!r}, expected {_not_found(minted)!r}"
    delete_stack(cf, stack_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
