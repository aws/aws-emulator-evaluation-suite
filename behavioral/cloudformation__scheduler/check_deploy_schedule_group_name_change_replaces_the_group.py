"""deploy-schedule-group-name-change-replaces-the-group."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-schedule-group-name-change-replaces-the-group"
GROUP = "deploy"
SERVICES = ["cloudformation", "scheduler"]


def _body(name: str, label: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Pool": {
                "Type": "AWS::Scheduler::ScheduleGroup",
                "Properties": {"Name": name, "Tags": [{"Key": "label", "Value": label}]},
            }
        },
        "Outputs": {"PoolArn": {"Value": {"Fn::GetAtt": ["Pool", "Arn"]}}},
    })


def _stack_settled(cf, stack_id: str, budget_s: float = 420.0) -> str:
    """Wait out every *_IN_PROGRESS status of the stack and return where it landed."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack stuck in {status!r} for {budget_s:.0f}s")
        time.sleep(5)


def _change_set_settled(cf, change_set_id: str, budget_s: float = 180.0) -> dict:
    """Describe a change set once its own status is no longer pending or in progress."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = cf.describe_change_set(ChangeSetName=change_set_id)
        if desc["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {desc['Status']!r} after {budget_s:.0f}s")
        time.sleep(3)


def _tear_stack(cf, stack_id: str) -> None:
    """Delete the stack and raise unless DELETE_COMPLETE is where it ends."""
    cf.delete_stack(StackName=stack_id)
    status = _stack_settled(cf, stack_id)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete finished as {status!r}")


def _tear_group(sch, name: str) -> None:
    """Delete one of this check's groups; only not-found means it is already gone."""
    try:
        sch.delete_schedule_group(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _pool_change(desc: dict) -> tuple:
    """(action, replacement, attributes needing recreation) planned for the group resource."""
    rows = [c["ResourceChange"] for c in desc.get("Changes", [])
            if c["ResourceChange"]["LogicalResourceId"] == "Pool"]
    assert len(rows) == 1, f"expected one planned change for the group, got {rows!r}"
    row = rows[0]
    recreate = sorted(d["Target"].get("Name", "") for d in row.get("Details", [])
                      if d["Target"].get("RequiresRecreation") == "Always")
    return row["Action"], row.get("Replacement"), recreate


def _missing(sch, name: str, budget_s: float = 120.0) -> tuple[str, str]:
    """Poll GetScheduleGroup until the group is refused as missing; return that refusal."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            state = sch.get_schedule_group(Name=name)["State"]
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name!r} still present ({state!r}) after {budget_s:.0f}s")
        time.sleep(3)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation",
      "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Name is create-only on a ScheduleGroup: a stack update renaming it plans and performs a
    replacement (new group under the new name, the old one deleted), while a tag change does not.
    """
    cf = ctx.client("cloudformation")
    sch = ctx.client("scheduler")
    stack = ctx.unique_name("sim2real-xsvc-sgren-")
    first, second = f"{stack}-a", f"{stack}-b"

    ctx.on_cleanup(lambda: _tear_group(sch, first))
    ctx.on_cleanup(lambda: _tear_group(sch, second))
    stack_id = cf.create_stack(StackName=stack, TemplateBody=_body(first, stack),
                               Tags=[{"Key": "sim2real", "Value": stack}])["StackId"]
    ctx.on_cleanup(lambda: _tear_stack(cf, stack_id))
    status = _stack_settled(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"initial deploy ended in {status!r}"
    before = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Pool")
    assert before["StackResourceDetail"]["PhysicalResourceId"] == first, (
        f"group physical id {before['StackResourceDetail']['PhysicalResourceId']!r}, "
        f"expected {first!r}"
    )

    retag = cf.create_change_set(StackName=stack_id, ChangeSetName="retag",
                                 TemplateBody=_body(first, f"{stack}-retagged"))
    retag_plan = _change_set_settled(cf, retag["Id"])
    assert retag_plan["Status"] == "CREATE_COMPLETE", (
        f"tag-only change set is {retag_plan['Status']!r}"
    )
    assert _pool_change(retag_plan) == ("Modify", "False", []), (
        f"tag-only change planned {_pool_change(retag_plan)!r}, expected an in-place Modify"
    )

    rename = cf.create_change_set(StackName=stack_id, ChangeSetName="rename",
                                  TemplateBody=_body(second, stack))
    rename_plan = _change_set_settled(cf, rename["Id"])
    assert rename_plan["Status"] == "CREATE_COMPLETE", (
        f"rename change set is {rename_plan['Status']!r}"
    )
    assert _pool_change(rename_plan) == ("Modify", "True", ["Name"]), (
        f"rename planned {_pool_change(rename_plan)!r}, expected a replacement forced by Name"
    )

    cf.execute_change_set(ChangeSetName=rename["Id"])
    status = _stack_settled(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"executing the rename ended in {status!r}"

    after = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Pool")
    assert after["StackResourceDetail"]["PhysicalResourceId"] == second, (
        f"after the rename the physical id is "
        f"{after['StackResourceDetail']['PhysicalResourceId']!r}, expected {second!r}"
    )
    partition = stack_id.split(":")[1]
    new_arn = f"arn:{partition}:scheduler:{ctx.region}:{ctx.account}:schedule-group/{second}"
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cf.describe_stacks(StackName=stack_id)["Stacks"][0].get("Outputs", [])}
    live = sch.get_schedule_group(Name=second)
    got = (outs.get("PoolArn") == new_arn, live["Arn"] == new_arn, live["State"])
    assert got == (True, True, "ACTIVE"), (
        f"(GetAtt is new ARN, described is new ARN, state) = {got!r}"
    )

    old = _missing(sch, first)
    want = ("ResourceNotFoundException", f"Schedule group {first} does not exist.")
    assert old == want, f"the replaced group read back as {old!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
