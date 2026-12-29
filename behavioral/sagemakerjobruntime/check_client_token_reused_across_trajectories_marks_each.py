"""client-token-reused-across-trajectories-marks-each."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "client-token-reused-across-trajectories-marks-each"
GROUP = "idempotency"
SERVICES = ["sagemakerjobruntime"]


def _error_of(fn):
    """(code, message) of the refusal ``fn`` meets; an accepted call raises with its answer."""
    try:
        got = fn()
    except ClientError as exc:
        detail = exc.response["Error"]
        return detail["Code"], detail.get("Message")
    raise AssertionError(f"the call was expected to be refused, it returned {got!r}")


def _after_write(read, unknown):
    """Re-reads while the write is not visible yet (the trajectory still unknown), at most 10 times."""
    got = read()
    for _ in range(9):
        if got != unknown:
            return got
        time.sleep(1)
        got = read()
    return got


@tags("axis:happy-path", "cap:c4", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """One client token sent on failed marks of different trajectories, in one job and in another,
    is not replayed as the first request: each mark takes effect, and each trajectory reads failed.
    """
    runtime = ctx.client("sagemakerjobruntime")
    prefix = f"arn:aws:sagemaker:{ctx.region}:{ctx.account}:job/AgentRFT/"
    first_job = prefix + ctx.unique_name("sim2real-behav-tokja-")
    second_job = prefix + ctx.unique_name("sim2real-behav-tokjb-")
    token = ctx.unique_name("sim2real-behav-shared-")
    first = ctx.unique_name("sim2real-behav-tokt1-")
    second = ctx.unique_name("sim2real-behav-tokt2-")
    third = ctx.unique_name("sim2real-behav-tokt3-")

    targets = [(first_job, first), (first_job, second), (second_job, third)]
    for job_arn, trajectory in targets:
        before = _error_of(lambda j=job_arn, t=trajectory: runtime.update_reward(
            JobArn=j, TrajectoryId=t, Rewards=[0.5]))
        expected = ("ResourceNotFoundException", f"Trajectory {trajectory} not found for account {ctx.account}")
        assert before == expected, f"before any mark a reward was refused as {before!r}, expected {expected!r}"

    for job_arn, trajectory in targets:
        answer = runtime.complete_rollout(
            JobArn=job_arn, TrajectoryId=trajectory, Status="failed", ClientToken=token
        )
        status = answer["ResponseMetadata"]["HTTPStatusCode"]
        assert status == 200, f"a failed mark carrying the shared token answered HTTP {status!r}, expected 200"

    for job_arn, trajectory in targets:
        after = _after_write(
            lambda j=job_arn, t=trajectory: _error_of(lambda: runtime.update_reward(
                JobArn=j, TrajectoryId=t, Rewards=[0.5])),
            ("ResourceNotFoundException", f"Trajectory {trajectory} not found for account {ctx.account}"),
        )
        expected = (
            "ValidationException",
            f"Cannot transition trajectory {trajectory} to reward_received from current status: failed",
        )
        assert after == expected, (
            f"a trajectory marked with the shared token answered a reward with {after!r}, expected {expected!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
