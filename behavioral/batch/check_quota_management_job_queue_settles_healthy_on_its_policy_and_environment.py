"""quota-management-job-queue-settles-healthy-on-its-policy-and-environment."""

from __future__ import annotations

import re
import time

from behavioral_harness import tags

CHECK = "quota-management-job-queue-settles-healthy-on-its-policy-and-environment"
GROUP = "job-queue"
SERVICES = ["batch"]

_TAGS = {"sim2real": "quota-management-queue"}
_SETTLE_S = 240
# Quota management needs capacity expressed per SageMaker instance type, not NUM_INSTANCES.
_INSTANCE_TYPE = "ml.m6i.xlarge"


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


def _drop_policy(bat, arn):
    """Delete the scheduling policy once no queue uses it, unless it is already gone."""
    if bat.describe_scheduling_policies(arns=[arn])["schedulingPolicies"]:
        bat.delete_scheduling_policy(arn=arn)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A SAGEMAKER_TRAINING queue joined to a quotaSharePolicy scheduling policy and an
    instance-type service environment settles ENABLED, VALID, 'JobQueue Healthy', keeping both links.

    Reference: https://docs.aws.amazon.com/batch/latest/userguide/create-quota-management-resources.html
    """
    bat = ctx.client("batch")
    policy_name = ctx.unique_name("sim2real-qm-sp-")
    env_name = ctx.unique_name("sim2real-qm-env-")
    queue_name = ctx.unique_name("sim2real-qm-jq-")
    prefix = rf"arn:aws[a-z-]*:batch:{re.escape(ctx.region)}:{ctx.account}"

    policy_arn = bat.create_scheduling_policy(
        name=policy_name,
        quotaSharePolicy={"idleResourceAssignmentStrategy": "FIFO"},
        tags=_TAGS,
    )["arn"]
    ctx.on_cleanup(lambda: _drop_policy(bat, policy_arn))
    assert re.fullmatch(rf"{prefix}:scheduling-policy/{re.escape(policy_name)}", policy_arn), (
        f"scheduling policy ARN has an unexpected form: {policy_arn!r}"
    )

    env_arn = bat.create_service_environment(
        serviceEnvironmentName=env_name,
        serviceEnvironmentType="SAGEMAKER_TRAINING",
        capacityLimits=[{"capacityUnit": _INSTANCE_TYPE, "maxCapacity": 1}],
        tags=_TAGS,
    )["serviceEnvironmentArn"]
    ctx.on_cleanup(lambda: _drop_environment(ctx, bat, env_name))
    assert re.fullmatch(rf"{prefix}:service-environment/{re.escape(env_name)}", env_arn), (
        f"service environment ARN has an unexpected form: {env_arn!r}"
    )
    env = _settle(lambda: _environment(bat, env_name), ctx, f"service environment {env_name}")
    assert env is not None and env.get("status") == "VALID", (
        f"the instance-type service environment did not settle VALID: {env!r}"
    )

    bat.create_job_queue(
        jobQueueName=queue_name,
        jobQueueType="SAGEMAKER_TRAINING",
        priority=1,
        schedulingPolicyArn=policy_arn,
        serviceEnvironmentOrder=[{"order": 1, "serviceEnvironment": env_name}],
        tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _drop_queue(ctx, bat, queue_name))

    queue = _settle(lambda: _queue(bat, queue_name), ctx, f"job queue {queue_name}")
    assert queue is not None, "the created quota management queue does not describe by name"
    seen = (queue.get("state"), queue.get("status"), queue.get("statusReason"))
    assert seen == ("ENABLED", "VALID", "JobQueue Healthy"), (
        f"state, status and reason were {seen!r}, expected ('ENABLED', 'VALID', 'JobQueue Healthy')"
    )
    assert queue.get("schedulingPolicyArn") == policy_arn, (
        f"the queue's schedulingPolicyArn was {queue.get('schedulingPolicyArn')!r}"
    )
    assert queue.get("serviceEnvironmentOrder") == [{"order": 1, "serviceEnvironment": env_arn}], (
        f"serviceEnvironmentOrder was {queue.get('serviceEnvironmentOrder')!r}"
    )

    policies = bat.describe_scheduling_policies(arns=[policy_arn])["schedulingPolicies"]
    assert len(policies) == 1, f"the queue's scheduling policy described as {policies!r}"
    assert policies[0].get("quotaSharePolicy") == {"idleResourceAssignmentStrategy": "FIFO"}, (
        f"the policy's quotaSharePolicy read back as {policies[0].get('quotaSharePolicy')!r}"
    )
    limits = _environment(bat, env_name)["capacityLimits"]
    assert limits == [{"capacityUnit": _INSTANCE_TYPE, "maxCapacity": 1}], (
        f"the environment's capacityLimits read back as {limits!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
