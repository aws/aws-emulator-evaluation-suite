"""deploy-control-panel-routing-controls-and-assertion-rule-stack."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-control-panel-routing-controls-and-assertion-rule-stack"
GROUP = "deploy"
SERVICES = ["cloudformation", "route53-recovery-control-config"]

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



def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}



def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]



def _poll(read, done, budget_s, what):
    """Read until ``done`` holds, at most ``budget_s`` seconds; raise quoting the last value."""
    end = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {seen!r}")
        time.sleep(2.0)


def _missing(read, code="ResourceNotFoundException"):
    """True once ``read`` is refused with the resource's not-found code."""
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == code:
            return True
        raise
    return False


def _remove(delete, waiting_codes, not_found="ResourceNotFoundException", budget_s=300.0):
    """A cleanup that deletes once its children have gone: a refusal in ``waiting_codes`` is retried
    with backoff inside ``budget_s``; not-found means already gone; anything else raises."""

    def go():
        end = time.monotonic() + budget_s
        pause = 2.0
        for _ in range(10):
            try:
                delete()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == not_found:
                    return
                if code not in waiting_codes or time.monotonic() > end:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 40.0)
        raise AssertionError(f"delete still refused after 10 attempts within {budget_s}s")

    return go


def _new_cluster(ctx, arc):
    """A cluster of the check's own, DEPLOYED, deleted at the end once its panels are gone."""
    arn = arc.create_cluster(
        ClusterName=ctx.unique_name("sim2real-xsvc-arc-"), Tags={"sim2real": "xsvc"}
    )["Cluster"]["ClusterArn"]
    ctx.on_cleanup(lambda: _drop_cluster(arc, arn))
    _poll(
        lambda: arc.describe_cluster(ClusterArn=arn)["Cluster"]["Status"],
        lambda s: s == "DEPLOYED",
        600.0,
        "cluster DEPLOYED",
    )
    return arn


def _drop_cluster(arc, arn):
    _remove(lambda: arc.delete_cluster(ClusterArn=arn), ("ConflictException", "ValidationException"))()
    _poll(
        lambda: _missing(lambda: arc.describe_cluster(ClusterArn=arn)),
        bool,
        600.0,
        "cluster deleted",
    )


def _template(cluster_arn, panel_name, primary_name, standby_name, rule_name):
    """A control panel with two routing controls and an at-least-one-on assertion rule over them."""
    panel = {"Fn::GetAtt": ["Panel", "ControlPanelArn"]}
    control = lambda name: {  # noqa: E731
        "Type": "AWS::Route53RecoveryControl::RoutingControl",
        "Properties": {"ClusterArn": cluster_arn, "ControlPanelArn": panel, "Name": name},
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Panel": {
                "Type": "AWS::Route53RecoveryControl::ControlPanel",
                "Properties": {"ClusterArn": cluster_arn, "Name": panel_name},
            },
            "Primary": control(primary_name),
            "Standby": control(standby_name),
            "AtLeastOneOn": {
                "Type": "AWS::Route53RecoveryControl::SafetyRule",
                "Properties": {
                    "ControlPanelArn": panel,
                    "Name": rule_name,
                    "RuleConfig": {"Type": "ATLEAST", "Threshold": 1, "Inverted": False},
                    "AssertionRule": {
                        "AssertedControls": [
                            {"Fn::GetAtt": ["Primary", "RoutingControlArn"]},
                            {"Fn::GetAtt": ["Standby", "RoutingControlArn"]},
                        ],
                        "WaitPeriodMs": 5000,
                    },
                },
            },
        },
        "Outputs": {
            "PanelArn": {"Value": panel},
            "PrimaryArn": {"Value": {"Fn::GetAtt": ["Primary", "RoutingControlArn"]}},
            "StandbyArn": {"Value": {"Fn::GetAtt": ["Standby", "RoutingControlArn"]}},
            "RuleArn": {"Value": {"Fn::GetAtt": ["AtLeastOneOn", "SafetyRuleArn"]}},
        },
    })


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control", "resource:account-singleton:route53-arc-cluster")
def run(ctx) -> None:
    """A stack's control panel, two routing controls and assertion rule read back through the ARC API
    as declared, wired to each other, and are gone from it once the stack is deleted.
    """
    cf = ctx.client("cloudformation")
    arc = ctx.client("route53-recovery-control-config")

    cluster_arn = _new_cluster(ctx, arc)
    panel_name = ctx.unique_name("sim2real-xsvc-cfnpanel-")
    primary_name = ctx.unique_name("sim2real-xsvc-primary-")
    standby_name = ctx.unique_name("sim2real-xsvc-standby-")
    rule_name = ctx.unique_name("sim2real-xsvc-atleast-")

    stack_id = create_stack(
        ctx, cf, ctx.unique_name("sim2real-xsvc-arcstack-"),
        _template(cluster_arn, panel_name, primary_name, standby_name, rule_name),
    )
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}"
    out = stack_outputs(cf, stack_id)
    panel_arn, rule_arn = out["PanelArn"], out["RuleArn"]
    declared = {out["PrimaryArn"]: primary_name, out["StandbyArn"]: standby_name}

    panel = _poll(
        lambda: arc.describe_control_panel(ControlPanelArn=panel_arn)["ControlPanel"],
        lambda p: p["Status"] == "DEPLOYED" and p["RoutingControlCount"] == 2,
        300.0,
        "control panel DEPLOYED with both routing controls",
    )
    assert (panel["Name"], panel["ClusterArn"], panel["DefaultControlPanel"]) == (
        panel_name, cluster_arn, False,
    ), f"control panel read back as {panel!r}"

    listed = {
        rc["RoutingControlArn"]: (rc["Name"], rc["ControlPanelArn"])
        for page in arc.get_paginator("list_routing_controls").paginate(ControlPanelArn=panel_arn)
        for rc in page["RoutingControls"]
    }
    assert listed == {arn: (name, panel_arn) for arn, name in declared.items()}, (
        f"routing controls in the stack's panel: {listed!r}"
    )

    rule = arc.describe_safety_rule(SafetyRuleArn=rule_arn)["AssertionRule"]
    got = (
        rule["Name"], rule["ControlPanelArn"], sorted(rule["AssertedControls"]),
        rule["WaitPeriodMs"], rule["RuleConfig"],
    )
    want = (
        rule_name, panel_arn, sorted(declared), 5000,
        {"Type": "ATLEAST", "Threshold": 1, "Inverted": False},
    )
    assert got == want, f"assertion rule read back as {got!r}, declared {want!r}"

    delete_stack(cf, stack_id)
    for arn in declared:
        _poll(
            lambda a=arn: _missing(lambda: arc.describe_routing_control(RoutingControlArn=a)),
            bool, 300.0, "routing control removed with the stack",
        )
    _poll(
        lambda: _missing(lambda: arc.describe_control_panel(ControlPanelArn=panel_arn)),
        bool, 300.0, "control panel removed with the stack",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
