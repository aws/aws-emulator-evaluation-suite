"""deploy-mgn-wave-round-trip-then-stack-delete."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-mgn-wave-round-trip-then-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "mgn"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack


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


def _wave_template(wave_name, description):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"MigrationWave": {"Type": "AWS::MGN::Wave", "Properties": {
            "Name": wave_name,
            "Description": description,
            "Tags": [{"Key": "sim2real-wave-label", "Value": wave_name}],
        }}},
        "Outputs": {
            "WaveRef": {"Value": {"Ref": "MigrationWave"}},
            "WaveArn": {"Value": {"Fn::GetAtt": ["MigrationWave", "Arn"]}},
            "WaveId": {"Value": {"Fn::GetAtt": ["MigrationWave", "WaveID"]}},
        },
    })


def _waves_named(mgn, wave_name):
    """Every wave in the account, across pages, whose name is ``wave_name``."""
    return [w for w in paginate(mgn, "list_waves", "items") if w.get("name") == wave_name]


def _wave_by_id(mgn, wave_id):
    return paginate(mgn, "list_waves", "items", filters={"waveIDs": [wave_id]})


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control",
      "requires:mgn-initialized")
def run(ctx) -> None:
    """A CloudFormation MGN wave reads back through ListWaves with its name, description and tags.

    An in-place description update keeps the same wave id; deleting the stack removes the wave.
    """
    cf = ctx.client("cloudformation")
    mgn = ctx.client("mgn")
    stack = ctx.unique_name("sim2real-cfnmgn-wave-")
    wave_name = ctx.unique_name("sim2real-cfnmgn-wave-w-")

    stack_id = create_stack(ctx, cf, stack, _wave_template(wave_name, "first cut of the wave"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    stack_arn = re.fullmatch(
        rf"arn:(aws[a-z-]*):cloudformation:{re.escape(ctx.region)}:{ctx.account}:stack/"
        rf"{re.escape(stack)}/[0-9a-f]{{8}}(?:-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}", stack_id)
    assert stack_arn, f"CreateStack StackId is not a stack ARN of this stack: {stack_id!r}"
    partition = stack_arn.group(1)

    # Ref against an independent read: the unfiltered, paginated ListWaves found by name.
    listed = until(lambda: _waves_named(mgn, wave_name), bool)
    assert len(listed) == 1, f"ListWaves holds {len(listed)} waves named after the template"
    wave = listed[0]
    assert re.fullmatch(r"wave-[0-9a-zA-Z]{17}", wave.get("waveID") or ""), (
        f"ListWaves waveID {wave.get('waveID')!r} is not a wave id"
    )
    want_arn = f"arn:{partition}:mgn:{ctx.region}:{ctx.account}:wave/{wave['waveID']}"
    assert wave["arn"] == want_arn, f"wave arn {wave['arn']!r}, expected {want_arn!r}"
    assert out["WaveRef"] == wave["arn"], f"Ref {out['WaveRef']!r} != arn {wave['arn']!r}"
    assert (out["WaveArn"], out["WaveId"]) == (wave["arn"], wave["waveID"]), (
        f"GetAtt Arn/WaveID {(out['WaveArn'], out['WaveId'])!r} != "
        f"{(wave['arn'], wave['waveID'])!r}"
    )
    got = {k: wave.get(k) for k in ("name", "description", "isArchived", "tags")}
    want = {"name": wave_name, "description": "first cut of the wave", "isArchived": False,
            "tags": {"sim2real-wave-label": wave_name, "sim2real": stack}}
    assert got == want, f"ListWaves reads {got!r}, expected {want!r}"

    # A Description change is an in-place update: the same wave id answers the new text.
    cf.update_stack(StackName=stack_id, TemplateBody=_wave_template(wave_name, "second cut"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"description update ended {status!r}"
    after = until(lambda: _wave_by_id(mgn, wave["waveID"]),
                  lambda items: [w.get("description") for w in items] == ["second cut"])
    assert [(w["waveID"], w["name"], w["creationDateTime"]) for w in after] == [
        (wave["waveID"], wave_name, wave["creationDateTime"])
    ], f"after the update the wave reads {after!r}"

    delete_stack(cf, stack_id)
    gone = until(lambda: _wave_by_id(mgn, wave["waveID"]), lambda items: items == [])
    assert gone == [], f"the deleted stack's wave still lists: {gone!r}"
    remaining = _waves_named(mgn, wave_name)
    assert remaining == [], f"a wave named after the template survives: {remaining!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
