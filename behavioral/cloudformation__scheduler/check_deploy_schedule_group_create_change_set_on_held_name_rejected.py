"""deploy-schedule-group-create-change-set-on-held-name-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-schedule-group-create-change-set-on-held-name-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "scheduler"]


def _group_template(name: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Members": {"Type": "AWS::Scheduler::ScheduleGroup",
                                  "Properties": {"Name": name}}},
    })


def _computed(cf, change_set_id: str, budget_s: float = 180.0) -> dict:
    """The change set's description once CloudFormation has finished computing it."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = cf.describe_change_set(ChangeSetName=change_set_id)
        if desc["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"change set {desc['Status']!r} after {budget_s:.0f}s")
        time.sleep(3)


def _drop_review_stack(cf, stack_id: str, budget_s: float = 300.0) -> None:
    """Delete a stack that only holds change sets; raise unless it reaches DELETE_COMPLETE."""
    cf.delete_stack(StackName=stack_id)
    deadline = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"deleting the review stack left it {status!r}")
        time.sleep(5)


def _drop_group(sch, name: str) -> None:
    """Delete a group this check made; a not-found answer means it is already gone."""
    try:
        sch.delete_schedule_group(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _plan(ctx, cf, stack: str, group: str) -> dict:
    """Compute (never execute) a CREATE change set deploying one group named ``group``."""
    made = cf.create_change_set(StackName=stack, ChangeSetName="first-deploy",
                                ChangeSetType="CREATE", TemplateBody=_group_template(group),
                                Tags=[{"Key": "sim2real", "Value": stack}])
    ctx.on_cleanup(lambda sid=made["StackId"]: _drop_review_stack(cf, sid))
    return _computed(cf, made["Id"])


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A first deploy of a ScheduleGroup whose Name another group already holds is refused while
    its change set is computed, so it can never execute and the held group stays as it was.
    """
    cf = ctx.client("cloudformation")
    sch = ctx.client("scheduler")
    base = ctx.unique_name("sim2real-xsvc-sgheld-")
    held, unused = f"{base}-held", f"{base}-unused"

    created = sch.create_schedule_group(Name=held, Tags=[{"Key": "sim2real", "Value": base}])
    ctx.on_cleanup(lambda: _drop_group(sch, held))
    assert sch.get_schedule_group(Name=held)["State"] == "ACTIVE", "the held group is not ACTIVE"

    # Control: the same template naming an unused group computes an executable Add.
    control = _plan(ctx, cf, f"{base}-c", unused)
    planned = [(c["ResourceChange"]["Action"], c["ResourceChange"]["LogicalResourceId"])
               for c in control.get("Changes", [])]
    assert (control["Status"], control["ExecutionStatus"], planned) == (
        "CREATE_COMPLETE", "AVAILABLE", [("Add", "Members")]
    ), f"unused-name plan: {control['Status']!r}, {control['ExecutionStatus']!r}, {planned!r}"

    refused = _plan(ctx, cf, f"{base}-r", held)
    got = (refused["Status"], refused["ExecutionStatus"])
    assert got == ("FAILED", "UNAVAILABLE"), (
        f"a plan creating the held name was {got!r}, expected ('FAILED', 'UNAVAILABLE')"
    )
    tags_now = {t["Key"]: t["Value"]
                for t in sch.list_tags_for_resource(ResourceArn=created["ScheduleGroupArn"])["Tags"]}
    still = (sch.get_schedule_group(Name=held)["State"], tags_now.get("sim2real"))
    assert still == ("ACTIVE", base), f"the held group reads {still!r} after the refused plan"

    # Restore: with the name freed, the identical plan computes as executable.
    sch.delete_schedule_group(Name=held)
    deadline = time.monotonic() + 120
    while True:
        try:
            sch.get_schedule_group(Name=held)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            break
        assert time.monotonic() < deadline, "the held group was still readable 120s after delete"
        time.sleep(3)
    again = _plan(ctx, cf, f"{base}-a", held)
    assert (again["Status"], again["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"the plan for the freed name was {again['Status']!r}, {again['ExecutionStatus']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
