"""complete-rollout-uppercase-status-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-rollout-uppercase-status-rejected"
GROUP = "validation"
SERVICES = ["sagemakerjobruntime"]


def _refused(fn):
    """The (code, message) ``fn`` is refused with; an accepted call raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _after_write(read, unknown):
    """Re-reads while the write is not visible yet (the trajectory still unknown), at most 10 times."""
    got = read()
    for _ in range(9):
        if got != unknown:
            return got
        time.sleep(1)
        got = read()
    return got


def _enum_message(value: str) -> str:
    return (
        f"1 validation error detected: Value '{value}' at 'status' failed to satisfy constraint: "
        "Member must satisfy enum value set: [ready, failed]"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """The completion status is matched case-sensitively: FAILED and READY are refused as outside
    the enum before any trajectory lookup and leave the trajectory unknown, while failed marks it.
    """
    runtime = ctx.client("sagemakerjobruntime")
    job_arn = (
        f"arn:aws:sagemaker:{ctx.region}:{ctx.account}:job/AgentRFT/"
        f"{ctx.unique_name('sim2real-behav-case-')}"
    )
    upper = ctx.unique_name("sim2real-behav-upper-")
    lower = ctx.unique_name("sim2real-behav-lower-")

    def _not_found(trajectory):
        return ("ResourceNotFoundException", f"Trajectory {trajectory} not found for account {ctx.account}")

    got = _refused(lambda: runtime.complete_rollout(JobArn=job_arn, TrajectoryId=upper, Status="FAILED"))
    assert got == ("ValidationException", _enum_message("FAILED")), (
        f"a failed mark spelled FAILED was refused as {got!r}, expected the enum value-set refusal"
    )

    # READY on a trajectory that does not exist: validation answers before the not-found lookup.
    got = _refused(lambda: runtime.complete_rollout(JobArn=job_arn, TrajectoryId=upper, Status="READY"))
    assert got == ("ValidationException", _enum_message("READY")), (
        f"a completion spelled READY was refused as {got!r}, expected the enum value-set refusal"
    )

    got = _refused(lambda: runtime.update_reward(JobArn=job_arn, TrajectoryId=upper, Rewards=[0.5]))
    assert got == _not_found(upper), (
        f"after the refused marks a reward on that trajectory was refused as {got!r}, "
        "expected the trajectory to be unknown"
    )

    accepted = runtime.complete_rollout(JobArn=job_arn, TrajectoryId=lower, Status="failed")
    status = accepted["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"the failed mark spelled failed answered HTTP {status!r}, expected 200"

    got = _after_write(
        lambda: _refused(lambda: runtime.update_reward(JobArn=job_arn, TrajectoryId=lower, Rewards=[0.5])),
        _not_found(lower),
    )
    expected = (
        "ValidationException",
        f"Cannot transition trajectory {lower} to reward_received from current status: failed",
    )
    assert got == expected, (
        f"after the accepted failed mark a reward was refused as {got!r}, expected the failed status"
    )

    got = _refused(lambda: runtime.update_reward(JobArn=job_arn, TrajectoryId=upper, Rewards=[0.5]))
    assert got == _not_found(upper), (
        f"after the control mark the refused trajectory answered {got!r}, expected it still unknown"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
