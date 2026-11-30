"""concurrent-failed-rollout-marks-once."""
from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "concurrent-failed-rollout-marks-once"
GROUP = "concurrency"
SERVICES = ["sagemakerjobruntime"]

_CALLERS = 5


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an acceptance raises, quoting the response."""
    try:
        accepted = fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error.get("Message")
    raise AssertionError(f"the call was expected to be refused but was accepted: {accepted!r}")


def _attempt(fn):
    """('accepted', None) or ('refused', (code, message)) for one racing call."""
    try:
        fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return "refused", (error["Code"], error.get("Message"))
    return "accepted", None


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Five simultaneous requests marking one unknown trajectory failed are accepted exactly once:
    every other request is refused because the trajectory is already failed, and a reward is then
    refused from the failed status.
    """
    runtime = ctx.client("sagemakerjobruntime")
    job_arn = (
        f"arn:aws:sagemaker:{ctx.region}:{ctx.account}:job/AgentRFT/"
        f"{ctx.unique_name('sim2real-behav-race-')}"
    )
    trajectory = ctx.unique_name("sim2real-behav-rollout-")

    before = _refusal(
        lambda: runtime.update_reward(JobArn=job_arn, TrajectoryId=trajectory, Rewards=[0.5])
    )
    code, message = before
    assert code == "ResourceNotFoundException", f"before any mark a reward was refused as {before!r}"
    assert message.startswith("Trajectory ") and message.endswith(f" not found for account {ctx.account}"), (
        f"before any mark the reward refusal message was {message!r}, expected the trajectory not found"
    )

    gate = threading.Barrier(_CALLERS)

    def _mark_failed():
        gate.wait(timeout=30)
        return _attempt(
            lambda: runtime.complete_rollout(JobArn=job_arn, TrajectoryId=trajectory, Status="failed")
        )

    with ThreadPoolExecutor(max_workers=_CALLERS) as pool:
        outcomes = [f.result() for f in [pool.submit(_mark_failed) for _ in range(_CALLERS)]]

    accepted = [o for o in outcomes if o[0] == "accepted"]
    refused = [o[1] for o in outcomes if o[0] == "refused"]
    assert len(accepted) == 1, (
        f"{len(accepted)} of {_CALLERS} concurrent failed marks were accepted, expected exactly 1"
    )
    wrong = [
        (code, message)
        for code, message in refused
        if code != "ValidationException"
        or not (
            message.startswith("Cannot transition trajectory ")
            and message.endswith(" to failed from current status: failed")
        )
    ]
    assert not wrong, (
        f"losing failed marks were refused as {wrong!r}, expected ValidationException for a "
        "transition to failed from current status failed"
    )

    after = _refusal(
        lambda: runtime.update_reward(JobArn=job_arn, TrajectoryId=trajectory, Rewards=[0.5])
    )
    code, message = after
    assert code == "ValidationException", f"after the race a reward was refused as {after!r}"
    assert message.startswith("Cannot transition trajectory ") and message.endswith(
        " to reward_received from current status: failed"
    ), f"after the race the reward refusal message was {message!r}, expected a transition from failed"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
