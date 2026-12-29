"""complete-rollout-repeated-failed-mark-accepted."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-rollout-repeated-failed-mark-accepted"
GROUP = "idempotency"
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


def _body(response):
    return {k: v for k, v in response.items() if k != "ResponseMetadata"}


@tags("axis:happy-path", "cap:c4", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Marking a trajectory failed again succeeds with the same empty answer, with its first
    ClientToken or a new one, and leaves it failed: a reward is still refused from that status.
    """
    runtime = ctx.client("sagemakerjobruntime")
    job = f"arn:aws:sagemaker:{ctx.region}:{ctx.account}:job/AgentRFT/{ctx.unique_name('sim2real-behav-rep-')}"
    trajectory = ctx.unique_name("sim2real-behav-rep-traj-")
    token = str(uuid.uuid4())
    sealed = (
        "ValidationException",
        f"Cannot transition trajectory {trajectory} to reward_received from current status: failed",
    )

    got = _refused(lambda: runtime.update_reward(JobArn=job, TrajectoryId=trajectory, Rewards=[0.5]))
    want = ("ResourceNotFoundException", f"Trajectory {trajectory} not found for account {ctx.account}")
    assert got == want, f"before any mark a reward was refused as {got!r}, expected {want!r}"

    attempts = (("first", token), ("same-token retry", token), ("new-token retry", str(uuid.uuid4())))
    for label, sent in attempts:
        answer = runtime.complete_rollout(
            JobArn=job, TrajectoryId=trajectory, Status="failed", ClientToken=sent
        )
        assert _body(answer) == {}, f"the {label} failed mark returned {_body(answer)!r}, expected {{}}"
        got = _after_mark(ctx, lambda: runtime.update_reward(JobArn=job, TrajectoryId=trajectory, Rewards=[0.5]))
        assert got == sealed, (
            f"after the {label} failed mark a reward was refused as {got!r}, expected {sealed!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
