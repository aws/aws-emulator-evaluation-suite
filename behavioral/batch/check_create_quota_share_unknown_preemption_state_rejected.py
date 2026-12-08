"""create-quota-share-unknown-preemption-state-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-quota-share-unknown-preemption-state-rejected"
GROUP = "quota-shares"
SERVICES = ["batch"]

_TAGS = {"sim2real": "create-quota-share-unknown-preemption-state-rejected"}
_CAPACITY = [{"maxCapacity": 1, "capacityUnit": "ml.m6i.large"}]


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


def _shares(batch, queue_arn):
    """Every quota share of the queue, across pages."""
    out, token = [], None
    while True:
        kwargs = {"jobQueue": queue_arn}
        if token:
            kwargs["nextToken"] = token
        page = batch.list_quota_shares(**kwargs)
        out.extend(page.get("quotaShares", []))
        token = page.get("nextToken")
        if not token:
            return out


def _share(batch, queue_arn, name):
    return next((s for s in _shares(batch, queue_arn) if s["quotaShareName"] == name), None)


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


def _remove_share(ctx, batch, queue_arn, name):
    """A share is disabled before it can be deleted; wait until it no longer lists."""
    share = _share(batch, queue_arn, name)
    if share is None:
        return
    arn = share["quotaShareArn"]
    batch.update_quota_share(quotaShareArn=arn, state="DISABLED")
    _settle(ctx, lambda: batch.describe_quota_share(quotaShareArn=arn),
            lambda s: s["state"] == "DISABLED" and s["status"] in ("VALID", "INVALID"),
            f"quota share {name} disabling")
    batch.delete_quota_share(quotaShareArn=arn)
    _settle(ctx, lambda: _share(batch, queue_arn, name), lambda s: s is None, f"quota share {name} deletion")


def _share_request(name, queue_arn, preemption):
    return dict(
        quotaShareName=name,
        jobQueue=queue_arn,
        capacityLimits=[dict(c) for c in _CAPACITY],
        resourceSharingConfiguration={"strategy": "RESERVE"},
        preemptionConfiguration={"inSharePreemption": preemption},
        tags=dict(_TAGS),
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateQuotaShare refuses an inSharePreemption outside ENABLED and DISABLED, naming the valid
    states, and adds no share to the queue, while the same request with DISABLED creates one.

    Reference: https://docs.aws.amazon.com/batch/latest/APIReference/API_CreateQuotaShare.html
    """
    batch = ctx.client("batch")
    env_name = ctx.unique_name("sim2real-behav-batch-se-")
    batch.create_service_environment(
        serviceEnvironmentName=env_name,
        serviceEnvironmentType="SAGEMAKER_TRAINING",
        capacityLimits=[dict(c) for c in _CAPACITY],
        tags=dict(_TAGS),
    )
    ctx.on_cleanup(lambda: _remove_env(ctx, batch, env_name))

    policy_arn = batch.create_scheduling_policy(
        name=ctx.unique_name("sim2real-behav-batch-sp-"),
        quotaSharePolicy={"idleResourceAssignmentStrategy": "FIFO"},
        tags=dict(_TAGS),
    )["arn"]
    ctx.on_cleanup(lambda: batch.delete_scheduling_policy(arn=policy_arn))

    env = _settle(ctx, lambda: _env(batch, env_name),
                  lambda e: e is not None and e["status"] in ("VALID", "INVALID"),
                  f"service environment {env_name} becoming VALID")
    assert env["status"] == "VALID", f"service environment settled as {env['status']!r}, not VALID"

    queue_name = ctx.unique_name("sim2real-behav-batch-jq-")
    queue_arn = batch.create_job_queue(
        jobQueueName=queue_name,
        priority=1,
        jobQueueType="SAGEMAKER_TRAINING",
        schedulingPolicyArn=policy_arn,
        serviceEnvironmentOrder=[{"order": 1, "serviceEnvironment": env_name}],
        tags=dict(_TAGS),
    )["jobQueueArn"]
    ctx.on_cleanup(lambda: _remove_queue(ctx, batch, queue_name))
    queue = _settle(ctx, lambda: _queue(batch, queue_name),
                    lambda q: q is not None and q["status"] in ("VALID", "INVALID"),
                    f"job queue {queue_name} becoming VALID")
    assert queue["status"] == "VALID", f"job queue settled as {queue['status']!r}, not VALID"

    refused_name = ctx.unique_name("sim2real-behav-batch-qsx-")
    try:
        accepted = batch.create_quota_share(**_share_request(refused_name, queue_arn, "ALWAYS"))
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        message = exc.response["Error"]["Message"]
        request_id = exc.response["ResponseMetadata"]["RequestId"]
    else:
        ctx.on_cleanup(lambda: _remove_share(ctx, batch, queue_arn, refused_name))
        raise AssertionError(f"a share with inSharePreemption ALWAYS was accepted: {accepted!r}")
    assert code == "ClientException", f"inSharePreemption ALWAYS was refused with {code!r}, not ClientException"
    expected = (
        "Error executing request, Exception : Invalid inSharePreemption state ALWAYS. "
        f"Valid inSharePreemption states are [ENABLED, DISABLED]., RequestId: {request_id}"
    )
    assert message == expected, (
        f"inSharePreemption ALWAYS was refused with message {message!r}, expected {expected!r}"
    )
    assert _shares(batch, queue_arn) == [], (
        f"the refused request left shares on the queue: {_shares(batch, queue_arn)!r}"
    )

    share_name = ctx.unique_name("sim2real-behav-batch-qs-")
    created = batch.create_quota_share(**_share_request(share_name, queue_arn, "DISABLED"))
    ctx.on_cleanup(lambda: _remove_share(ctx, batch, queue_arn, share_name))
    share_arn = created["quotaShareArn"]
    assert share_arn == f"{queue_arn}/quota-share/{share_name}", (
        f"the share ARN {share_arn!r} is not the queue ARN followed by /quota-share/{share_name}"
    )
    described = _settle(ctx, lambda: batch.describe_quota_share(quotaShareArn=share_arn),
                        lambda s: s["status"] in ("VALID", "INVALID"),
                        f"quota share {share_name} becoming VALID")
    assert described["status"] == "VALID", f"the share settled as {described['status']!r}, not VALID"
    assert described["preemptionConfiguration"] == {"inSharePreemption": "DISABLED"}, (
        f"the share reads back preemption {described['preemptionConfiguration']!r}"
    )
    listed = [s["quotaShareName"] for s in _shares(batch, queue_arn)]
    assert listed == [share_name], f"the queue lists shares {listed!r}, expected only {share_name!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
