"""complete-rollout-default-status-unknown-trajectory-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-rollout-default-status-unknown-trajectory-rejected"
GROUP = "lifecycle"
SERVICES = ["sagemakerjobruntime"]


def _refusal_of(fn):
    """The (code, message) that ``fn`` raised; raises when the call was accepted."""
    try:
        reply = fn()
    except ClientError as exc:
        e = exc.response["Error"]
        return e["Code"], e.get("Message")
    raise AssertionError(f"a refusal was expected, the call was accepted with {reply!r}")


def _after_write(read, unknown):
    """Re-reads while the write is not visible yet (the trajectory still unknown), at most 10 times."""
    got = read()
    for _ in range(9):
        if got != unknown:
            return got
        time.sleep(1)
        got = read()
    return got


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A completion with no status acts as ready: on a never-sampled trajectory both it and an
    explicit ready are refused as not found and seal nothing, so a failed mark is still accepted.
    """
    runtime = ctx.client("sagemakerjobruntime")
    job_arn = (
        f"arn:aws:sagemaker:{ctx.region}:{ctx.account}:job/AgentRFT/"
        f"{ctx.unique_name('sim2real-behav-dflt-')}"
    )
    trajectory = ctx.unique_name("sim2real-behav-unsampled-")
    missing = ("ResourceNotFoundException", f"Trajectory {trajectory} not found for account {ctx.account}")

    omitted = _refusal_of(lambda: runtime.complete_rollout(JobArn=job_arn, TrajectoryId=trajectory))
    assert omitted == missing, f"a completion with no status was refused as {omitted!r}, expected {missing!r}"

    explicit = _refusal_of(
        lambda: runtime.complete_rollout(JobArn=job_arn, TrajectoryId=trajectory, Status="ready")
    )
    assert explicit == omitted, (
        f"an explicit ready answered {explicit!r} where the omitted status answered {omitted!r}"
    )

    reward = _refusal_of(lambda: runtime.update_reward(JobArn=job_arn, TrajectoryId=trajectory, Rewards=[1.0]))
    assert reward == missing, (
        f"after both completions a reward was refused as {reward!r}, expected the trajectory unknown"
    )

    marked = runtime.complete_rollout(JobArn=job_arn, TrajectoryId=trajectory, Status="failed")
    code = marked["ResponseMetadata"]["HTTPStatusCode"]
    assert code == 200, f"a failed mark after the refused completions answered HTTP {code!r}, expected 200"

    sealed = _after_write(
        lambda: _refusal_of(lambda: runtime.update_reward(JobArn=job_arn, TrajectoryId=trajectory, Rewards=[1.0])),
        missing,
    )
    want = (
        "ValidationException",
        f"Cannot transition trajectory {trajectory} to reward_received from current status: failed",
    )
    assert sealed == want, f"after the failed mark a reward was refused as {sealed!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
