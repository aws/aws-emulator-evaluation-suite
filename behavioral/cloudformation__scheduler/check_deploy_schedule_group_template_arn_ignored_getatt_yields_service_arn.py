"""deploy-schedule-group-template-arn-ignored-getatt-yields-service-arn."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-schedule-group-template-arn-ignored-getatt-yields-service-arn"
GROUP = "deploy"
SERVICES = ["cloudformation", "scheduler"]


def _settled_status(cf, stack_id: str, budget_s: float = 420.0) -> str:
    """Poll a stack until its status is no longer an *_IN_PROGRESS one, and return it."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(5)


def _remove_stack(cf, stack_id: str) -> None:
    """Delete the stack and raise unless it reaches DELETE_COMPLETE."""
    cf.delete_stack(StackName=stack_id)
    status = _settled_status(cf, stack_id)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended in {status!r}")


def _drop_group(sch, name: str) -> None:
    """Delete a schedule group this check owns; only its absence counts as already gone."""
    try:
        sch.delete_schedule_group(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _until_absent(sch, name: str, budget_s: float = 120.0) -> tuple[str, str]:
    """Poll GetScheduleGroup until it refuses, returning that refusal."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            state = sch.get_schedule_group(Name=name)["State"]
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name!r} still readable in state {state!r}")
        time.sleep(3)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation",
      "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A ScheduleGroup's Arn is the service's: a value the template supplies is not applied, and
    Fn::GetAtt Arn returns the ARN Scheduler minted from the group's own name.
    """
    cf = ctx.client("cloudformation")
    sch = ctx.client("scheduler")
    stack = ctx.unique_name("sim2real-xsvc-sgarn-")
    group = f"{stack}-grp"
    decoy = f"{stack}-other"
    supplied = f"arn:aws:scheduler:{ctx.region}:{ctx.account}:schedule-group/{decoy}"

    ctx.on_cleanup(lambda: _drop_group(sch, group))
    body = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Grp": {
                "Type": "AWS::Scheduler::ScheduleGroup",
                "Properties": {"Name": group, "Arn": supplied},
            }
        },
        "Outputs": {
            "GroupArn": {"Value": {"Fn::GetAtt": ["Grp", "Arn"]}},
            "GroupRef": {"Value": {"Ref": "Grp"}},
        },
    }
    created = cf.create_stack(StackName=stack, TemplateBody=json.dumps(body),
                              Tags=[{"Key": "sim2real", "Value": stack}])
    stack_id = created["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cf, stack_id))

    status = _settled_status(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"stack settled in {status!r}, expected CREATE_COMPLETE"

    partition = stack_id.split(":")[1]
    minted = f"arn:{partition}:scheduler:{ctx.region}:{ctx.account}:schedule-group/{group}"
    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cf.describe_stacks(StackName=stack_id)["Stacks"][0].get("Outputs", [])}
    assert outputs.get("GroupRef") == group, f"Ref resolved to {outputs.get('GroupRef')!r}"
    assert outputs.get("GroupArn") != supplied, "GetAtt Arn returned the template-supplied value"

    described = sch.get_schedule_group(Name=group)
    got = (outputs.get("GroupArn") == minted, described["Arn"] == minted, described["State"])
    assert got == (True, True, "ACTIVE"), (
        f"GetAtt-matches-minted, described-matches-minted, state = {got!r}; expected the ARN "
        f"built from the group name in both and ACTIVE"
    )

    refused = _refusal(lambda: sch.get_schedule_group(Name=decoy))
    want = ("ResourceNotFoundException", f"Schedule group {decoy} does not exist.")
    assert refused == want, f"reading the group the template's Arn named gave {refused!r}"

    _remove_stack(cf, stack_id)
    gone = _until_absent(sch, group)
    want_gone = ("ResourceNotFoundException", f"Schedule group {group} does not exist.")
    assert gone == want_gone, f"after the stack delete GetScheduleGroup gave {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
