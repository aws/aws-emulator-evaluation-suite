"""trajectory-id-lookup-case-sensitive-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trajectory-id-lookup-case-sensitive-rejected"
GROUP = "state"
SERVICES = ["sagemakerjobruntime"]


def _refused(call):
    """Return (code, message) of the refusal ``call`` meets; raise if AWS accepts it."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call was accepted: {answer!r}")


def _after_mark(ctx, call):
    """The refusal of ``call`` once a mark just recorded is visible: not-found is retried, backing off."""
    delay = 1.0
    for _ in range(5):
        got = _refused(call)
        if got[0] != "ResourceNotFoundException" or (ctx.time_left() or 60.0) < delay + 10:
            return got
        time.sleep(delay)
        delay *= 2
    return got


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Trajectory ids are matched case-sensitively: after a mixed-case id is marked failed, its
    lower- and upper-case spellings are unknown trajectories while the exact id refuses a reward.
    """
    runtime = ctx.client("sagemakerjobruntime")
    job = f"arn:aws:sagemaker:{ctx.region}:{ctx.account}:job/AgentRFT/{ctx.unique_name('sim2real-behav-case-')}"
    exact = "RolloutCase-" + ctx.unique_name("sim2real-behav-")
    spellings = (exact.lower(), exact.upper())
    assert exact not in spellings, f"the trajectory id {exact!r} has no case to vary"

    runtime.complete_rollout(JobArn=job, TrajectoryId=exact, Status="failed")

    got = _after_mark(ctx, lambda: runtime.update_reward(JobArn=job, TrajectoryId=exact, Rewards=[0.0]))
    want = (
        "ValidationException",
        f"Cannot transition trajectory {exact} to reward_received from current status: failed",
    )
    assert got == want, f"a reward on the exact id was refused as {got!r}, expected {want!r}"

    for spelling in spellings:
        got = _refused(lambda s=spelling: runtime.update_reward(JobArn=job, TrajectoryId=s, Rewards=[0.0]))
        want = ("ResourceNotFoundException", f"Trajectory {spelling} not found for account {ctx.account}")
        assert got == want, f"a reward on {spelling!r} was refused as {got!r}, expected {want!r}"
        got = _refused(lambda s=spelling: runtime.complete_rollout(JobArn=job, TrajectoryId=s, Status="ready"))
        assert got == want, f"completing {spelling!r} as ready was refused as {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
