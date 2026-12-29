"""failed-mark-creates-no-job-for-sampling-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "failed-mark-creates-no-job-for-sampling-rejected"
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
    """Trajectory state recorded by a failed mark does not make its job exist: Sample and the
    streaming Sample on that job and trajectory are still refused because the job is not found.
    """
    runtime = ctx.client("sagemakerjobruntime")
    job = f"arn:aws:sagemaker:{ctx.region}:{ctx.account}:job/AgentRFT/{ctx.unique_name('sim2real-behav-nojob-')}"
    trajectory = ctx.unique_name("sim2real-behav-nojob-traj-")
    prompt = json.dumps({"messages": [{"role": "user", "content": "Reply with one word."}]}).encode()

    runtime.complete_rollout(JobArn=job, TrajectoryId=trajectory, Status="failed")
    got = _after_mark(ctx, lambda: runtime.update_reward(JobArn=job, TrajectoryId=trajectory, Rewards=[0.25]))
    want = (
        "ValidationException",
        f"Cannot transition trajectory {trajectory} to reward_received from current status: failed",
    )
    assert got == want, f"the failed mark left no state: a reward was refused as {got!r}, expected {want!r}"

    no_job = ("ValidationException", f"Could not find job with jobArn {job}")
    got = _refused(lambda: runtime.sample(JobArn=job, TrajectoryId=trajectory, Body=prompt))
    assert got == no_job, f"Sample on the marked trajectory was refused as {got!r}, expected {no_job!r}"
    got = _refused(lambda: runtime.sample_with_response_stream(JobArn=job, TrajectoryId=trajectory, Body=prompt))
    assert got == no_job, f"the streaming Sample was refused as {got!r}, expected {no_job!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
