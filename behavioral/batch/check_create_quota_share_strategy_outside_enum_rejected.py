"""create-quota-share-strategy-outside-enum-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-quota-share-strategy-outside-enum-rejected"
GROUP = "validation"
SERVICES = ["batch"]

_TAGS = {"sim2real": "quota-share-strategy"}
_LIMITS = [{"maxCapacity": 1, "capacityUnit": "ml.m5.large"}]


def _refusal(fn):
    """(code, message, request id) of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response["ResponseMetadata"]["RequestId"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _absent(exc) -> bool:
    err = exc.response["Error"]
    return err["Code"] == "ClientException" and "does not exist" in err.get("Message", "")


def _poll(ctx, read, done, what, budget_s=300):
    """Re-read until ``done(value)``; reads first, then waits 2 s between reads."""
    deadline = time.monotonic() + min(budget_s, max(ctx.time_left() - 20, 10))
    while True:
        value = read()
        if done(value):
            return value
        assert time.monotonic() < deadline, f"{what}: last read {value!r}"
        time.sleep(2)


def _one(items):
    return items[0] if items else None


def _settled(item):
    return item is None or item["status"] not in ("CREATING", "UPDATING")


def _retire(ctx, batch, kind, arn):
    """Disable a service environment or job queue, delete it, wait until it no longer describes."""
    if kind == "queue":
        read = lambda: _one(batch.describe_job_queues(jobQueues=[arn])["jobQueues"])
        disable = lambda: batch.update_job_queue(jobQueue=arn, state="DISABLED")
        delete = lambda: batch.delete_job_queue(jobQueue=arn)
    else:
        read = lambda: _one(
            batch.describe_service_environments(serviceEnvironments=[arn])["serviceEnvironments"]
        )
        disable = lambda: batch.update_service_environment(serviceEnvironment=arn, state="DISABLED")
        delete = lambda: batch.delete_service_environment(serviceEnvironment=arn)
    item = _poll(ctx, read, _settled, f"{kind} still changing")
    if item is None:
        return
    if item["state"] != "DISABLED":
        disable()
        item = _poll(ctx, read, _settled, f"{kind} still disabling")
    if item is not None and item["status"] != "DELETING":
        delete()
    _poll(ctx, read, lambda v: v is None, f"{kind} still present after delete")


def _drop_policy(ctx, batch, arn):
    """Delete the scheduling policy, waiting out the refusal given while a queue still holds it."""
    for attempt in range(8):
        try:
            batch.delete_scheduling_policy(arn=arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ClientException" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 20))


def _drop_share(ctx, batch, arn):
    """Disable and delete a quota share, then wait until describing it is refused as absent."""
    try:
        share = _poll(ctx, lambda: batch.describe_quota_share(quotaShareArn=arn), _settled, "share changing")
        if share["state"] != "DISABLED":
            batch.update_quota_share(quotaShareArn=arn, state="DISABLED")
            _poll(ctx, lambda: batch.describe_quota_share(quotaShareArn=arn), _settled, "share disabling")
        batch.delete_quota_share(quotaShareArn=arn)
    except ClientError as exc:
        if not _absent(exc):
            raise
        return

    def gone():
        try:
            batch.describe_quota_share(quotaShareArn=arn)
        except ClientError as exc:
            if _absent(exc):
                return True
            raise
        return False

    _poll(ctx, gone, bool, "quota share still describes after delete")


def _quota_queue(ctx, batch):
    """A SageMaker training job queue under a quota-share scheduling policy; returns its ARN."""
    policy_arn = batch.create_scheduling_policy(
        name=ctx.unique_name("sim2real-behav-qsp-"),
        quotaSharePolicy={"idleResourceAssignmentStrategy": "FIFO"},
        tags=_TAGS,
    )["arn"]
    ctx.on_cleanup(lambda: _drop_policy(ctx, batch, policy_arn))
    assert policy_arn.startswith(f"arn:aws:batch:{ctx.region}:{ctx.account}:scheduling-policy/"), policy_arn

    env_arn = batch.create_service_environment(
        serviceEnvironmentName=ctx.unique_name("sim2real-behav-sev-"),
        serviceEnvironmentType="SAGEMAKER_TRAINING",
        capacityLimits=[{"maxCapacity": 1, "capacityUnit": "ml.m5.large"}],
        tags=_TAGS,
    )["serviceEnvironmentArn"]
    ctx.on_cleanup(lambda: _retire(ctx, batch, "service environment", env_arn))
    assert env_arn.startswith(f"arn:aws:batch:{ctx.region}:{ctx.account}:service-environment/"), env_arn
    env = _poll(
        ctx,
        lambda: _one(batch.describe_service_environments(serviceEnvironments=[env_arn])["serviceEnvironments"]),
        lambda v: v is not None and _settled(v),
        "service environment not settled",
    )
    assert env["status"] == "VALID", f"service environment is {env['status']!r}"

    queue_arn = batch.create_job_queue(
        jobQueueName=ctx.unique_name("sim2real-behav-qjq-"),
        priority=1,
        jobQueueType="SAGEMAKER_TRAINING",
        serviceEnvironmentOrder=[{"order": 1, "serviceEnvironment": env_arn}],
        schedulingPolicyArn=policy_arn,
        tags=_TAGS,
    )["jobQueueArn"]
    ctx.on_cleanup(lambda: _retire(ctx, batch, "queue", queue_arn))
    assert queue_arn.startswith(f"arn:aws:batch:{ctx.region}:{ctx.account}:job-queue/"), queue_arn
    queue = _poll(
        ctx,
        lambda: _one(batch.describe_job_queues(jobQueues=[queue_arn])["jobQueues"]),
        lambda v: v is not None and _settled(v),
        "job queue not settled",
    )
    assert queue["status"] == "VALID", f"job queue is {queue['status']!r}"
    return queue_arn


def _share_names(batch, queue_arn):
    names, token = [], None
    while True:
        page = batch.list_quota_shares(jobQueue=queue_arn, **({"nextToken": token} if token else {}))
        names += [s["quotaShareName"] for s in page.get("quotaShares", [])]
        token = page.get("nextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A quota share whose sharing strategy is outside RESERVE, LEND and LEND_AND_BORROW is refused
    naming the allowed strategies and is never created; the same request with LEND creates it.
    """
    batch = ctx.client("batch")
    queue_arn = _quota_queue(ctx, batch)
    share_name = ctx.unique_name("sim2real-behav-qs-")

    def create(strategy):
        return batch.create_quota_share(
            quotaShareName=share_name,
            jobQueue=queue_arn,
            capacityLimits=_LIMITS,
            resourceSharingConfiguration={"strategy": strategy},
            preemptionConfiguration={"inSharePreemption": "DISABLED"},
            tags=_TAGS,
        )

    code, message, rid = _refusal(lambda: create("BORROW"))
    assert code == "ClientException", f"strategy BORROW was refused with {code!r}"
    expected = (
        "Error executing request, Exception : Invalid strategy BORROW. "
        f"Valid strategies are [RESERVE, LEND, LEND_AND_BORROW]., RequestId: {rid}"
    )
    assert message == expected, f"strategy BORROW refused with {message!r}"
    assert share_name not in _share_names(batch, queue_arn), "the refused quota share is listed on its queue"

    share_arn = create("LEND")["quotaShareArn"]
    ctx.on_cleanup(lambda: _drop_share(ctx, batch, share_arn))
    assert share_arn.startswith(f"arn:aws:batch:{ctx.region}:{ctx.account}:") and share_arn.endswith(
        f"/{share_name}"
    ), f"quotaShareArn has an unexpected shape: {share_arn!r}"

    share = _poll(ctx, lambda: batch.describe_quota_share(quotaShareArn=share_arn), _settled, "share not settled")
    assert share["status"] == "VALID", f"the LEND quota share is {share['status']!r}"
    assert share["resourceSharingConfiguration"]["strategy"] == "LEND", (
        f"stored sharing configuration: {share['resourceSharingConfiguration']!r}"
    )
    assert share["quotaShareName"] == share_name, f"quotaShareName: {share['quotaShareName']!r}"
    listed = _poll(ctx, lambda: _share_names(batch, queue_arn), lambda v: share_name in v, "share not listed")
    assert listed.count(share_name) == 1, f"the share is listed {listed.count(share_name)} times"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
