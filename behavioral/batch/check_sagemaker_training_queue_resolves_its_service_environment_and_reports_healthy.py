"""sagemaker-training-queue-resolves-its-service-environment-and-reports-healthy."""

from __future__ import annotations

import re
import time

from behavioral_harness import tags

CHECK = "sagemaker-training-queue-resolves-its-service-environment-and-reports-healthy"
GROUP = "job-queue"
SERVICES = ["batch"]

_TAGS = {"sim2real": "sagemaker-queue-healthy"}
_SETTLE_S = 240


def _deadline(ctx, cap_s):
    left = ctx.time_left()
    return time.monotonic() + (cap_s if left is None else max(5.0, min(cap_s, left - 30)))


def _queue(bat, ref):
    found = bat.describe_job_queues(jobQueues=[ref])["jobQueues"]
    return found[0] if found else None


def _environment(bat, ref):
    found = bat.describe_service_environments(serviceEnvironments=[ref])["serviceEnvironments"]
    return found[0] if found else None


def _settle(read, ctx, what):
    """Read until the resource leaves its CREATING/UPDATING/DELETING phase; raise on timeout."""
    end = _deadline(ctx, _SETTLE_S)
    while True:
        item = read()
        if item is None or item.get("status") in ("VALID", "INVALID", "DELETED"):
            return item
        if time.monotonic() > end:
            raise AssertionError(f"{what} still in status {item.get('status')!r} at the deadline")
        time.sleep(2)


def _drop_queue(ctx, bat, name):
    """Disable, then delete the queue and wait until it no longer describes as live."""
    item = _settle(lambda: _queue(bat, name), ctx, f"job queue {name}")
    if item is None or item.get("status") == "DELETED":
        return
    if item.get("state") != "DISABLED":
        bat.update_job_queue(jobQueue=name, state="DISABLED")
        _settle(lambda: _queue(bat, name), ctx, f"job queue {name}")
    bat.delete_job_queue(jobQueue=name)
    end = _deadline(ctx, _SETTLE_S)
    while (item := _queue(bat, name)) is not None and item.get("status") != "DELETED":
        if time.monotonic() > end:
            raise AssertionError(f"job queue {name} still {item.get('status')!r} after delete")
        time.sleep(2)


def _drop_environment(ctx, bat, name):
    """Disable, then delete the service environment and wait until it is gone."""
    item = _settle(lambda: _environment(bat, name), ctx, f"service environment {name}")
    if item is None or item.get("status") == "DELETED":
        return
    if item.get("state") != "DISABLED":
        bat.update_service_environment(serviceEnvironment=name, state="DISABLED")
        _settle(lambda: _environment(bat, name), ctx, f"service environment {name}")
    bat.delete_service_environment(serviceEnvironment=name)
    end = _deadline(ctx, _SETTLE_S)
    while (item := _environment(bat, name)) is not None and item.get("status") != "DELETED":
        if time.monotonic() > end:
            raise AssertionError(f"service environment {name} still {item.get('status')!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A SAGEMAKER_TRAINING queue named onto its service environment by name settles ENABLED and
    VALID with the healthy reason, and its order holds that environment's ARN, not the name sent.

    Reference: https://docs.aws.amazon.com/batch/latest/userguide/create-sagemaker-job-queue.html
    """
    bat = ctx.client("batch")
    env_name = ctx.unique_name("sim2real-smq-env-")
    queue_name = ctx.unique_name("sim2real-smq-jq-")
    prefix = rf"arn:aws[a-z-]*:batch:{re.escape(ctx.region)}:{ctx.account}"

    made = bat.create_service_environment(
        serviceEnvironmentName=env_name,
        serviceEnvironmentType="SAGEMAKER_TRAINING",
        capacityLimits=[{"capacityUnit": "NUM_INSTANCES", "maxCapacity": 1}],
        tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _drop_environment(ctx, bat, env_name))
    env_arn = made["serviceEnvironmentArn"]
    assert re.fullmatch(rf"{prefix}:service-environment/{re.escape(env_name)}", env_arn), (
        f"service environment ARN has an unexpected form: {env_arn!r}"
    )

    env = _settle(lambda: _environment(bat, env_name), ctx, f"service environment {env_name}")
    assert env is not None and env.get("status") == "VALID", (
        f"the service environment did not settle VALID: {env!r}"
    )

    created = bat.create_job_queue(
        jobQueueName=queue_name,
        jobQueueType="SAGEMAKER_TRAINING",
        priority=1,
        serviceEnvironmentOrder=[{"order": 1, "serviceEnvironment": env_name}],
        tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _drop_queue(ctx, bat, queue_name))
    queue_arn = created["jobQueueArn"]
    assert re.fullmatch(rf"{prefix}:job-queue/{re.escape(queue_name)}", queue_arn), (
        f"job queue ARN has an unexpected form: {queue_arn!r}"
    )

    queue = _settle(lambda: _queue(bat, queue_name), ctx, f"job queue {queue_name}")
    assert queue is not None, "the created job queue does not describe by name"
    seen = (queue.get("state"), queue.get("status"), queue.get("statusReason"))
    assert seen == ("ENABLED", "VALID", "JobQueue Healthy"), (
        f"state, status and reason were {seen!r}, expected ('ENABLED', 'VALID', 'JobQueue Healthy')"
    )
    assert queue.get("jobQueueType") == "SAGEMAKER_TRAINING", (
        f"jobQueueType was {queue.get('jobQueueType')!r}"
    )
    order = queue.get("serviceEnvironmentOrder")
    assert order == [{"order": 1, "serviceEnvironment": env_arn}], (
        f"serviceEnvironmentOrder was {order!r}, expected order 1 naming the environment by ARN"
    )
    assert queue.get("computeEnvironmentOrder") == [], (
        f"a service-environment queue listed compute environments: "
        f"{queue.get('computeEnvironmentOrder')!r}"
    )
    assert queue.get("jobQueueArn") == queue_arn, (
        f"described jobQueueArn {queue.get('jobQueueArn')!r} differs from the one CreateJobQueue returned"
    )

    by_arn = _queue(bat, queue_arn)
    assert by_arn is not None and by_arn.get("jobQueueName") == queue_name, (
        f"describing the queue by its ARN returned {by_arn!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
