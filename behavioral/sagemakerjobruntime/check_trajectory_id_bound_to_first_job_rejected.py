"""trajectory-id-bound-to-first-job-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trajectory-id-bound-to-first-job-rejected"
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


def _sealed(trajectory):
    return (
        "ValidationException",
        f"Cannot transition trajectory {trajectory} to reward_received from current status: failed",
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A trajectory id belongs to the job that first marked it: a later failed mark of that id under
    another job is accepted, yet that job still finds no such trajectory while its own ids resolve.
    """
    runtime = ctx.client("sagemakerjobruntime")
    prefix = f"arn:aws:sagemaker:{ctx.region}:{ctx.account}:job/AgentRFT/"
    owner = prefix + ctx.unique_name("sim2real-behav-owner-")
    other = prefix + ctx.unique_name("sim2real-behav-other-")
    shared = ctx.unique_name("sim2real-behav-shared-")
    own = ctx.unique_name("sim2real-behav-own-")

    def unknown(trajectory):
        return ("ResourceNotFoundException", f"Trajectory {trajectory} not found for account {ctx.account}")

    runtime.complete_rollout(JobArn=owner, TrajectoryId=shared, Status="failed")
    got = _after_mark(ctx, lambda: runtime.update_reward(JobArn=owner, TrajectoryId=shared, Rewards=[1.0]))
    assert got == _sealed(shared), (
        f"the first job's reward was refused as {got!r}, expected {_sealed(shared)!r}"
    )

    marked = runtime.complete_rollout(JobArn=other, TrajectoryId=shared, Status="failed")
    accepted = {k: v for k, v in marked.items() if k != "ResponseMetadata"}
    assert accepted == {}, f"the second job's failed mark of the id returned {accepted!r}, expected {{}}"
    runtime.complete_rollout(JobArn=other, TrajectoryId=own, Status="failed")
    got = _after_mark(ctx, lambda: runtime.update_reward(JobArn=other, TrajectoryId=own, Rewards=[1.0]))
    assert got == _sealed(own), (
        f"the second job's own trajectory refused a reward as {got!r}, expected {_sealed(own)!r}"
    )

    got = _refused(lambda: runtime.update_reward(JobArn=other, TrajectoryId=shared, Rewards=[1.0]))
    assert got == unknown(shared), (
        f"the second job found the first job's trajectory: {got!r}, expected {unknown(shared)!r}"
    )
    got = _refused(lambda: runtime.complete_rollout(JobArn=other, TrajectoryId=shared, Status="ready"))
    assert got == unknown(shared), (
        f"completing it under the second job was refused as {got!r}, expected {unknown(shared)!r}"
    )
    got = _refused(lambda: runtime.update_reward(JobArn=owner, TrajectoryId=own, Rewards=[1.0]))
    assert got == unknown(own), (
        f"the first job found the second job's trajectory: {got!r}, expected {unknown(own)!r}"
    )
    got = _refused(lambda: runtime.update_reward(JobArn=owner, TrajectoryId=shared, Rewards=[1.0]))
    assert got == _sealed(shared), (
        f"after the second job's mark the first job's reward was refused as {got!r}, "
        f"expected {_sealed(shared)!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
