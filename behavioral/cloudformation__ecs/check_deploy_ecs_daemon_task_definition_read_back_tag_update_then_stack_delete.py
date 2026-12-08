"""deploy-ecs-daemon-task-definition-read-back-tag-update-then-stack-delete."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-ecs-daemon-task-definition-read-back-tag-update-then-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "ecs"]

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

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete.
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


# ---- The daemon task definition template and its ECS reads. ----

# An AWS-published base image; registering a definition pulls nothing.
_IMAGE = "public.ecr.aws/amazonlinux/amazonlinux:2023"


def _template(family, label):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Agent": {"Type": "AWS::ECS::DaemonTaskDefinition", "Properties": {
            "Family": family,
            "Cpu": "256",
            "Memory": "512",
            "PidMode": "shared",
            "IpcMode": "none",
            "ContainerDefinitions": [{
                "Name": "probe-agent",
                "Image": _IMAGE,
                "Essential": True,
                "Memory": 128,
                "Command": ["sleep", "3600"],
                "Environment": [{"Name": "AGENT_MODE", "Value": "collect"}],
            }],
            "Tags": [{"Key": "sim2real-agent-label", "Value": label}],
        }}},
        "Outputs": {
            "AgentRef": {"Value": {"Ref": "Agent"}},
            "AgentArn": {"Value": {"Fn::GetAtt": ["Agent", "DaemonTaskDefinitionArn"]}},
        },
    })


def _family_arns(ecs, family):
    """Every ACTIVE daemon task definition ARN of ``family``, across all pages."""
    arns, token = [], None
    for _ in range(20):
        kw = {"family": family, "status": "ACTIVE"}
        if token:
            kw["nextToken"] = token
        page = ecs.list_daemon_task_definitions(**kw)
        arns += [s["arn"] for s in page["daemonTaskDefinitions"]]
        token = page.get("nextToken")
        if not token:
            return arns
    raise AssertionError(f"ListDaemonTaskDefinitions for {family!r} never ended its pages")


def _tags(ecs, arn):
    return {t["key"]: t["value"] for t in ecs.list_tags_for_resource(resourceArn=arn)["tags"]}


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation daemon task definition reads back through ECS with its templated properties.

    A tag change updates the same revision in place; deleting the stack deletes the definition.
    """
    cf = ctx.client("cloudformation")
    ecs = ctx.client("ecs")
    stack = ctx.unique_name("sim2real-cfndtd-rt-")
    family = ctx.unique_name("sim2real-cfndtd-fam-")

    stack_id = create_stack(ctx, cf, stack, _template(family, "first"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    arn = f"arn:{partition}:ecs:{ctx.region}:{ctx.account}:daemon-task-definition/{family}:1"
    assert (out["AgentRef"], out["AgentArn"]) == (arn, arn), (
        f"Ref {out['AgentRef']!r} and GetAtt {out['AgentArn']!r}, expected both {arn!r}"
    )

    # Ref against an independent list by family, polled until the registration is listed.
    listed = until(lambda: _family_arns(ecs, family), bool)
    assert listed == [arn], f"ListDaemonTaskDefinitions({family!r}) returned {listed!r}"

    dtd = ecs.describe_daemon_task_definition(daemonTaskDefinition=arn)["daemonTaskDefinition"]
    got = {k: dtd.get(k) for k in ("daemonTaskDefinitionArn", "family", "revision", "status",
                                   "cpu", "memory", "pidMode", "ipcMode")}
    want = {"daemonTaskDefinitionArn": arn, "family": family, "revision": 1, "status": "ACTIVE",
            "cpu": "256", "memory": "512", "pidMode": "shared", "ipcMode": "none"}
    assert got == want, f"DescribeDaemonTaskDefinition read {got!r}, expected {want!r}"
    containers = [{k: c.get(k) for k in ("name", "image", "essential", "memory", "command",
                                         "environment")}
                  for c in dtd["containerDefinitions"]]
    want_containers = [{"name": "probe-agent", "image": _IMAGE, "essential": True, "memory": 128,
                        "command": ["sleep", "3600"],
                        "environment": [{"name": "AGENT_MODE", "value": "collect"}]}]
    assert containers == want_containers, f"container definitions read {containers!r}"
    first_tags = until(lambda: _tags(ecs, arn), lambda t: "sim2real-agent-label" in t)
    assert first_tags == {"sim2real": stack, "sim2real-agent-label": "first"}, (
        f"tags after create {first_tags!r}"
    )

    # Tags update with no interruption: the same revision carries the new value, none is added.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(family, "second"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"tag update ended {status!r}"
    assert stack_outputs(cf, stack_id)["AgentRef"] == arn, "the tag update replaced the resource"
    second_tags = until(lambda: _tags(ecs, arn),
                        lambda t: t.get("sim2real-agent-label") == "second")
    assert second_tags == {"sim2real": stack, "sim2real-agent-label": "second"}, (
        f"tags after update {second_tags!r}"
    )
    after = ecs.describe_daemon_task_definition(daemonTaskDefinition=arn)["daemonTaskDefinition"]
    kept = (after["revision"], after["status"], after["registeredAt"])
    assert kept == (1, "ACTIVE", dtd["registeredAt"]), (
        f"after the tag update the definition reads {kept!r}"
    )
    listed = until(lambda: _family_arns(ecs, family), bool)
    assert listed == [arn], f"after the tag update the family lists {listed!r}"

    # Deleting the stack deletes the definition: it leaves the ACTIVE list and is no longer ACTIVE.
    delete_stack(cf, stack_id)
    gone = until(lambda: _family_arns(ecs, family), lambda a: a == [])
    assert gone == [], f"the deleted definition is still ACTIVE: {gone!r}"
    final = ecs.describe_daemon_task_definition(daemonTaskDefinition=arn)["daemonTaskDefinition"]
    assert final["status"] != "ACTIVE", (
        f"after the stack delete the definition reads status {final['status']!r}"
    )
    assert final["daemonTaskDefinitionArn"] == arn, (
        f"the deleted definition reads back as {final['daemonTaskDefinitionArn']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
