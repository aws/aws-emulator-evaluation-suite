"""ecs-capacity-provider-name-length-bounds-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecs-capacity-provider-name-length-bounds-rejected"
GROUP = "ecs-target-limits"
SERVICES = ["scheduler"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "scheduler.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_UNASSUMABLE = "The execution role you provide must allow AWS EventBridge Scheduler to assume the role."
_FIELD = "target.ecsParameters.capacityProviderStrategy.1.member.capacityProvider"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _schedule(ctx, name, role_arn, provider):
    """Keyword arguments for a disabled ECS-target schedule using one capacity provider."""
    return {
        "Name": name,
        "State": "DISABLED",
        "ScheduleExpression": "rate(7 days)",
        "FlexibleTimeWindow": {"Mode": "OFF"},
        "Target": {
            "Arn": f"arn:aws:ecs:{ctx.region}:{ctx.account}:cluster/{name}",
            "RoleArn": role_arn,
            "EcsParameters": {
                "TaskDefinitionArn": (
                    f"arn:aws:ecs:{ctx.region}:{ctx.account}:task-definition/{name}:1"
                ),
                "CapacityProviderStrategy": [{"capacityProvider": provider, "weight": 1}],
            },
        },
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An ECS target's capacityProvider name is stored at 255 characters and refused at 256 and
    at 0 with a ValidationException naming the member, and no refused schedule exists.
    """
    iam = ctx.client("iam")
    scheduler = ctx.client("scheduler")
    unchecked = ctx.client("scheduler", config=Config(parameter_validation=False))

    role = ctx.unique_name("sim2real-cpbound-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    kept = ctx.unique_name("sim2real-cpbound-ok-")
    at_limit = ("cp" + kept + "p" * 255)[:255]
    # A freshly created role becomes assumable by the service only after IAM propagates it.
    for attempt in range(10):
        try:
            scheduler.create_schedule(**_schedule(ctx, kept, role_arn, at_limit))
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err.get("Message") != _UNASSUMABLE or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(
        lambda: scheduler.delete_schedule(Name=kept), "ResourceNotFoundException"
    ))
    stored = scheduler.get_schedule(Name=kept)["Target"]["EcsParameters"]
    assert stored["CapacityProviderStrategy"][0]["capacityProvider"] == at_limit, (
        f"the 255-character capacity provider read back as "
        f"{stored['CapacityProviderStrategy']!r}"
    )

    over = ctx.unique_name("sim2real-cpbound-long-")
    too_long = at_limit + "q"
    # Each teardown is registered before its call, so a wrongly accepted request is removed too.
    ctx.on_cleanup(_teardown(
        lambda: scheduler.delete_schedule(Name=over), "ResourceNotFoundException"
    ))
    got = _refusal(lambda: scheduler.create_schedule(**_schedule(ctx, over, role_arn, too_long)))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at '{_FIELD}' failed to satisfy "
        "constraint: Member must have length less than or equal to 255",
    )
    assert got == want, f"a 256-character capacity provider was answered {got!r}, not {want!r}"

    empty = ctx.unique_name("sim2real-cpbound-empty-")
    ctx.on_cleanup(_teardown(
        lambda: scheduler.delete_schedule(Name=empty), "ResourceNotFoundException"
    ))
    got = _refusal(lambda: unchecked.create_schedule(**_schedule(ctx, empty, role_arn, "")))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '' at '{_FIELD}' failed to satisfy "
        "constraint: Member must have length greater than or equal to 1",
    )
    assert got == want, f"an empty capacity provider was answered {got!r}, not {want!r}"

    for name in (over, empty):
        got = _refusal(lambda n=name: scheduler.get_schedule(Name=n))
        want = ("ResourceNotFoundException", f"Schedule {name} does not exist.")
        assert got == want, f"reading a refused schedule gave {got!r}, not {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
