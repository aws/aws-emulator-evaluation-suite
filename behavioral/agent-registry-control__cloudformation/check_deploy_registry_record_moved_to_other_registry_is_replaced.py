"""deploy-registry-record-moved-to-other-registry-is-replaced."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-registry-record-moved-to-other-registry-is-replaced"
GROUP = "deploy"
SERVICES = ["agent-registry-control", "cloudformation"]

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


def _refusal(fn):
    """(Error.Code, Error.Message) of the ClientError ``fn()`` raises; a success fails."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call answered {answer!r}")


def _stack_template(home_name, away_name, entry_name, payload, holder):
    """Two registries and one CUSTOM record held by the registry whose logical id is ``holder``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Home": {"Type": "AWS::AgentRegistry::Registry", "Properties": {"Name": home_name}},
            "Away": {"Type": "AWS::AgentRegistry::Registry", "Properties": {"Name": away_name}},
            "Entry": {"Type": "AWS::AgentRegistry::RegistryRecord", "Properties": {
                "RegistryId": {"Fn::GetAtt": [holder, "RegistryId"]},
                "Name": entry_name,
                "RecordType": "CUSTOM",
                "Descriptors": {"Custom": {"Data": payload}},
            }},
        },
        "Outputs": {
            "HomeArn": {"Value": {"Ref": "Home"}},
            "HomeId": {"Value": {"Fn::GetAtt": ["Home", "RegistryId"]}},
            "AwayArn": {"Value": {"Ref": "Away"}},
            "AwayId": {"Value": {"Fn::GetAtt": ["Away", "RegistryId"]}},
            "EntryArn": {"Value": {"Ref": "Entry"}},
            "EntryId": {"Value": {"Fn::GetAtt": ["Entry", "RecordId"]}},
            "EntryRegistryArn": {"Value": {"Fn::GetAtt": ["Entry", "RegistryArn"]}},
        },
    })


def _entries(arc, registry_id):
    """(recordArn, recordId, name) of every record the registry lists."""
    return sorted((r["recordArn"], r["recordId"], r["name"]) for r in paginate(
        arc, "list_registry_records", "registryRecords", registryId=registry_id))


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Pointing a stack's RegistryRecord at another registry replaces it: a new record id appears
    in the new registry with the same name and descriptor, and the old one is ResourceNotFound.
    """
    cfn = ctx.client("cloudformation")
    arc = ctx.client("agent-registry-control")
    stack = ctx.unique_name("sim2real-xsvc-armove-")
    home_name = ctx.unique_name("sim2real-xsvc-armove-home-")
    away_name = ctx.unique_name("sim2real-xsvc-armove-away-")
    entry_name = ctx.unique_name("sim2real-xsvc-armove-entry-")
    payload = json.dumps({"purpose": "moves between registries", "n": 7})

    stack_id = create_stack(
        ctx, cfn, stack, _stack_template(home_name, away_name, entry_name, payload, "Home"))
    status = wait_stack(cfn, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}")
    first = stack_outputs(cfn, stack_id)
    partition = stack_id.split(":")[1]
    reg_arn = re.compile(rf"arn:{partition}:agent-registry:{re.escape(ctx.region)}:"
                         rf"{ctx.account}:registry/([a-zA-Z0-9]{{12,16}})")
    for key in ("HomeArn", "AwayArn"):
        m = reg_arn.fullmatch(first[key])
        assert m and m.group(1) == first[key.replace("Arn", "Id")], (
            f"{key} {first[key]!r} does not end in its RegistryId {first[key.replace('Arn', 'Id')]!r}")
    home_id, away_id = first["HomeId"], first["AwayId"]
    assert home_id != away_id, f"both registries read the id {home_id!r}"
    old_id = first["EntryId"]
    assert re.fullmatch(r"[a-zA-Z0-9]{12}", old_id), f"RecordId {old_id!r}"
    assert first["EntryArn"] == f"{first['HomeArn']}/record/{old_id}", (
        f"record Ref {first['EntryArn']!r} is not under {first['HomeArn']!r}")
    assert first["EntryRegistryArn"] == first["HomeArn"], (
        f"GetAtt RegistryArn {first['EntryRegistryArn']!r} != {first['HomeArn']!r}")
    home_rows = until(lambda: _entries(arc, home_id), bool)
    assert home_rows == [(first["EntryArn"], old_id, entry_name)], f"home lists {home_rows!r}"
    away_rows = _entries(arc, away_id)
    assert away_rows == [], f"the other registry lists {away_rows!r} before the move"

    # RegistryId is create-only: the update must create a record in Away and delete the old one.
    cfn.update_stack(StackName=stack_id, TemplateBody=_stack_template(
        home_name, away_name, entry_name, payload, "Away"))
    status = wait_stack(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"move ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}")
    second = stack_outputs(cfn, stack_id)
    assert (second["HomeArn"], second["AwayArn"]) == (first["HomeArn"], first["AwayArn"]), (
        f"registries changed across the move: {second!r} vs {first!r}")
    new_id = second["EntryId"]
    assert re.fullmatch(r"[a-zA-Z0-9]{12}", new_id), f"RecordId after the move {new_id!r}"
    assert new_id != old_id, f"the moved record kept its id {old_id!r}"
    assert second["EntryArn"] == f"{first['AwayArn']}/record/{new_id}", (
        f"record Ref after the move {second['EntryArn']!r} is not under {first['AwayArn']!r}")
    assert second["EntryRegistryArn"] == first["AwayArn"], (
        f"GetAtt RegistryArn after the move {second['EntryRegistryArn']!r}")
    physical = cfn.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Entry")["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == second["EntryArn"], f"physical id {physical!r} != Ref {second['EntryArn']!r}"

    away_rows = until(lambda: _entries(arc, away_id), bool)
    assert away_rows == [(second["EntryArn"], new_id, entry_name)], f"away lists {away_rows!r}"
    moved = arc.get_registry_record(registryId=away_id, recordId=new_id)
    got = (moved["name"], moved["recordType"], moved["descriptors"], moved["registryArn"])
    want = (entry_name, "CUSTOM", {"custom": {"data": payload}}, first["AwayArn"])
    assert got == want, f"moved record reads {got!r}, expected {want!r}"
    home_rows = until(lambda: _entries(arc, home_id), lambda rows: rows == [])
    assert home_rows == [], f"home still lists {home_rows!r}"
    refused = _refusal(lambda: arc.get_registry_record(registryId=home_id, recordId=old_id))
    assert refused == ("ResourceNotFoundException", f"Registry record with ID {old_id} not found."), (
        f"refusal {refused!r}")
    still = arc.get_registry(registryId=home_id)["registryArn"]
    assert still == first["HomeArn"], f"home registry reads {still!r} after the move"

    delete_stack(cfn, stack_id)
    for reg_id in (home_id, away_id):
        until_raises(lambda r=reg_id: arc.get_registry(registryId=r))
        refused = _refusal(lambda r=reg_id: arc.get_registry(registryId=r))
        assert refused == ("ResourceNotFoundException", f"Registry with ARN {reg_id} not found."), (
            f"refusal {refused!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
