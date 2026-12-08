"""create-job-queue-unknown-state-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-job-queue-unknown-state-rejected"
GROUP = "job-queues"
SERVICES = ["batch"]

_TAGS = {"sim2real": "create-job-queue-unknown-state-rejected"}


def _settle(ctx, read, done, what, cap_s=240.0):
    """Re-read until ``done(value)`` holds, backing off from 2 s, within the check's own budget."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(1.0, min(cap_s, left - 10.0))
    deadline = time.monotonic() + budget
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not happen within {budget:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _env(batch, name):
    found = batch.describe_service_environments(serviceEnvironments=[name])["serviceEnvironments"]
    return found[0] if found else None


def _queue(batch, name):
    found = batch.describe_job_queues(jobQueues=[name])["jobQueues"]
    return found[0] if found else None


def _remove_env(ctx, batch, name):
    """Disable, then delete the service environment and wait until it no longer lists."""
    if _env(batch, name) is None:
        return
    batch.update_service_environment(serviceEnvironment=name, state="DISABLED")
    _settle(ctx, lambda: _env(batch, name),
            lambda e: e is None or (e["state"] == "DISABLED" and e["status"] in ("VALID", "INVALID")),
            f"service environment {name} disabling")
    batch.delete_service_environment(serviceEnvironment=name)
    _settle(ctx, lambda: _env(batch, name), lambda e: e is None, f"service environment {name} deletion")


def _remove_queue(ctx, batch, name):
    """Disable, then delete the job queue and wait until it no longer lists."""
    if _queue(batch, name) is None:
        return
    batch.update_job_queue(jobQueue=name, state="DISABLED")
    _settle(ctx, lambda: _queue(batch, name),
            lambda q: q is None or (q["state"] == "DISABLED" and q["status"] in ("VALID", "INVALID")),
            f"job queue {name} disabling")
    batch.delete_job_queue(jobQueue=name)
    _settle(ctx, lambda: _queue(batch, name), lambda q: q is None, f"job queue {name} deletion")


def _queue_request(name, env_name, state):
    return dict(
        jobQueueName=name,
        state=state,
        priority=1,
        jobQueueType="SAGEMAKER_TRAINING",
        serviceEnvironmentOrder=[{"order": 1, "serviceEnvironment": env_name}],
        tags=dict(_TAGS),
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateJobQueue refuses a state outside ENABLED and DISABLED, naming the valid states, and
    creates no queue, while the same request with state DISABLED creates a disabled queue.

    Reference: https://docs.aws.amazon.com/batch/latest/APIReference/API_CreateJobQueue.html
    """
    batch = ctx.client("batch")
    env_name = ctx.unique_name("sim2real-behav-batch-se-")
    batch.create_service_environment(
        serviceEnvironmentName=env_name,
        serviceEnvironmentType="SAGEMAKER_TRAINING",
        capacityLimits=[{"maxCapacity": 1, "capacityUnit": "NUM_INSTANCES"}],
        tags=dict(_TAGS),
    )
    ctx.on_cleanup(lambda: _remove_env(ctx, batch, env_name))
    env = _settle(ctx, lambda: _env(batch, env_name),
                  lambda e: e is not None and e["status"] in ("VALID", "INVALID"),
                  f"service environment {env_name} becoming VALID")
    assert env["status"] == "VALID", f"service environment settled as {env['status']!r}, not VALID"

    refused_name = ctx.unique_name("sim2real-behav-batch-jqx-")
    try:
        accepted = batch.create_job_queue(**_queue_request(refused_name, env_name, "PAUSED"))
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        message = exc.response["Error"]["Message"]
        request_id = exc.response["ResponseMetadata"]["RequestId"]
    else:
        ctx.on_cleanup(lambda: _remove_queue(ctx, batch, refused_name))
        raise AssertionError(f"a queue with state PAUSED was accepted: {accepted!r}")
    assert code == "ClientException", f"state PAUSED was refused with {code!r}, not ClientException"
    expected = (
        "Error executing request, Exception : Invalid job queue state PAUSED. "
        f"Valid states are [ENABLED, DISABLED]., RequestId: {request_id}"
    )
    assert message == expected, f"state PAUSED was refused with message {message!r}, expected {expected!r}"
    assert _queue(batch, refused_name) is None, (
        f"the refused request left a queue behind: {_queue(batch, refused_name)!r}"
    )

    queue_name = ctx.unique_name("sim2real-behav-batch-jq-")
    created = batch.create_job_queue(**_queue_request(queue_name, env_name, "DISABLED"))
    ctx.on_cleanup(lambda: _remove_queue(ctx, batch, queue_name))
    assert created["jobQueueName"] == queue_name, f"create answered name {created['jobQueueName']!r}"
    queue = _settle(ctx, lambda: _queue(batch, queue_name),
                    lambda q: q is not None and q["status"] in ("VALID", "INVALID"),
                    f"job queue {queue_name} becoming VALID")
    assert queue["status"] == "VALID", f"the DISABLED queue settled as {queue['status']!r}, not VALID"
    assert queue["state"] == "DISABLED", f"the queue reads back state {queue['state']!r}, not DISABLED"
    assert queue["jobQueueArn"] == created["jobQueueArn"], (
        f"describe answered ARN {queue['jobQueueArn']!r}, create answered {created['jobQueueArn']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
