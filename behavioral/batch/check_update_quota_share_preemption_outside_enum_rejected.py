"""update-quota-share-preemption-outside-enum-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-quota-share-preemption-outside-enum-rejected"
GROUP = "quota-shares"
SERVICES = ["batch"]

_MARK = {"sim2real": "update-quota-share-preemption"}
_LIMITS = [{"capacityUnit": "ml.c5.xlarge", "maxCapacity": 2}]
_SETTLED = ("VALID", "INVALID")


def _wait(ctx, probe, ready, label, ceiling_s=300.0):
    """Poll ``probe()`` until ``ready`` accepts it, bounded by the check's remaining time."""
    remaining = ctx.time_left()
    limit = ceiling_s if remaining is None else max(1.0, min(ceiling_s, remaining - 15.0))
    stop = time.monotonic() + limit
    gap = 1.0
    while True:
        seen = probe()
        if ready(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{label} not reached in {limit:.0f}s; last read {seen!r}")
        time.sleep(gap)
        gap = min(gap * 2, 8.0)


def _one(items):
    return items[0] if items else None


def _drop_environment(ctx, batch, name):
    """A service environment is disabled and settled before it can be deleted."""
    read = lambda: _one(batch.describe_service_environments(serviceEnvironments=[name])["serviceEnvironments"])
    if read() is None:
        return
    batch.update_service_environment(serviceEnvironment=name, state="DISABLED")
    _wait(ctx, read, lambda e: e is None or (e["state"] == "DISABLED" and e["status"] in _SETTLED),
          f"environment {name} disabled")
    batch.delete_service_environment(serviceEnvironment=name)
    _wait(ctx, read, lambda e: e is None, f"environment {name} gone")


def _drop_queue(ctx, batch, name):
    """A job queue is disabled and settled before it can be deleted."""
    read = lambda: _one(batch.describe_job_queues(jobQueues=[name])["jobQueues"])
    if read() is None:
        return
    batch.update_job_queue(jobQueue=name, state="DISABLED")
    _wait(ctx, read, lambda q: q is None or (q["state"] == "DISABLED" and q["status"] in _SETTLED),
          f"queue {name} disabled")
    batch.delete_job_queue(jobQueue=name)
    _wait(ctx, read, lambda q: q is None, f"queue {name} gone")


def _drop_share(ctx, batch, arn):
    """A quota share is disabled before it can be deleted; it is gone once Describe refuses it."""
    read = lambda: batch.describe_quota_share(quotaShareArn=arn)
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Message"] == f"{arn} does not exist.":
            return
        raise
    batch.update_quota_share(quotaShareArn=arn, state="DISABLED")
    _wait(ctx, read, lambda s: s["state"] == "DISABLED" and s["status"] in _SETTLED, f"share {arn} disabled")
    batch.delete_quota_share(quotaShareArn=arn)

    def gone():
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Message"] == f"{arn} does not exist.":
                return True
            raise
        return False

    _wait(ctx, gone, bool, f"share {arn} gone")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateQuotaShare refuses an inSharePreemption outside ENABLED and DISABLED, naming the valid
    states, and leaves the share's preemption as it was, while the same update with ENABLED applies.

    Reference: https://docs.aws.amazon.com/batch/latest/APIReference/API_UpdateQuotaShare.html
    """
    batch = ctx.client("batch")

    env = ctx.unique_name("sim2real-behav-batch-qpenv-")
    batch.create_service_environment(
        serviceEnvironmentName=env, serviceEnvironmentType="SAGEMAKER_TRAINING",
        capacityLimits=[dict(x) for x in _LIMITS], tags=dict(_MARK),
    )
    ctx.on_cleanup(lambda: _drop_environment(ctx, batch, env))

    policy = batch.create_scheduling_policy(
        name=ctx.unique_name("sim2real-behav-batch-qppol-"),
        quotaSharePolicy={"idleResourceAssignmentStrategy": "FIFO"}, tags=dict(_MARK),
    )["arn"]
    ctx.on_cleanup(lambda: batch.delete_scheduling_policy(arn=policy))

    _wait(ctx, lambda: _one(batch.describe_service_environments(
        serviceEnvironments=[env])["serviceEnvironments"]),
        lambda e: e is not None and e["status"] == "VALID", f"environment {env} VALID")

    queue = ctx.unique_name("sim2real-behav-batch-qpq-")
    queue_arn = batch.create_job_queue(
        jobQueueName=queue, jobQueueType="SAGEMAKER_TRAINING", priority=3, schedulingPolicyArn=policy,
        serviceEnvironmentOrder=[{"order": 1, "serviceEnvironment": env}], tags=dict(_MARK),
    )["jobQueueArn"]
    ctx.on_cleanup(lambda: _drop_queue(ctx, batch, queue))
    _wait(ctx, lambda: _one(batch.describe_job_queues(jobQueues=[queue])["jobQueues"]),
          lambda v: v is not None and v["status"] == "VALID", f"queue {queue} VALID")

    share = ctx.unique_name("sim2real-behav-batch-qps-")
    share_arn = batch.create_quota_share(
        quotaShareName=share, jobQueue=queue_arn, capacityLimits=[dict(x) for x in _LIMITS],
        resourceSharingConfiguration={"strategy": "RESERVE"},
        preemptionConfiguration={"inSharePreemption": "DISABLED"}, tags=dict(_MARK),
    )["quotaShareArn"]
    ctx.on_cleanup(lambda arn=share_arn: _drop_share(ctx, batch, arn))
    read_share = lambda: batch.describe_quota_share(quotaShareArn=share_arn)
    _wait(ctx, read_share, lambda s: s["status"] == "VALID", f"share {share} VALID")

    try:
        echoed = batch.update_quota_share(
            quotaShareArn=share_arn, preemptionConfiguration={"inSharePreemption": "PARTIAL"}
        )
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        message = exc.response["Error"]["Message"]
        rid = exc.response["ResponseMetadata"]["RequestId"]
    else:
        raise AssertionError(f"inSharePreemption PARTIAL was accepted on update: {echoed!r}")
    assert code == "ClientException", f"inSharePreemption PARTIAL was refused with {code!r}"
    expected = (
        "Error executing request, Exception : Invalid inSharePreemption state PARTIAL. "
        f"Valid inSharePreemption states are [ENABLED, DISABLED]., RequestId: {rid}"
    )
    assert message == expected, f"the refusal read {message!r}, expected {expected!r}"

    unchanged = _wait(ctx, read_share, lambda s: s["status"] == "VALID", f"share {share} VALID")
    assert unchanged["preemptionConfiguration"] == {"inSharePreemption": "DISABLED"}, (
        f"after the refused update the share reads {unchanged['preemptionConfiguration']!r}"
    )

    applied = batch.update_quota_share(
        quotaShareArn=share_arn, preemptionConfiguration={"inSharePreemption": "ENABLED"}
    )
    assert applied["quotaShareArn"] == share_arn, f"the update answered for {applied['quotaShareArn']!r}"
    _wait(ctx, read_share,
          lambda s: s["status"] == "VALID" and s["preemptionConfiguration"] == {"inSharePreemption": "ENABLED"},
          f"share {share} VALID with preemption ENABLED")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
