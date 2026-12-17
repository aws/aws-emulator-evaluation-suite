"""second-quota-management-queue-on-connected-environment-rejected."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "second-quota-management-queue-on-connected-environment-rejected"
GROUP = "job-queue"
SERVICES = ["batch"]

_TAGS = {"sim2real": "quota-management-connected-env"}
_SETTLE_S = 240
_INSTANCE_TYPE = "ml.m6i.xlarge"


def _deadline(ctx, cap_s):
    left = ctx.time_left()
    return time.monotonic() + (cap_s if left is None else max(5.0, min(cap_s, left - 30)))


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but succeeded: {answer!r}")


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


def _new_environment(ctx, bat, name):
    arn = bat.create_service_environment(
        serviceEnvironmentName=name,
        serviceEnvironmentType="SAGEMAKER_TRAINING",
        capacityLimits=[{"capacityUnit": _INSTANCE_TYPE, "maxCapacity": 1}],
        tags=_TAGS,
    )["serviceEnvironmentArn"]
    ctx.on_cleanup(lambda: _drop_environment(ctx, bat, name))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:batch:{re.escape(ctx.region)}:{ctx.account}:service-environment/"
        rf"{re.escape(name)}",
        arn,
    ), f"service environment ARN has an unexpected form: {arn!r}"
    env = _settle(lambda: _environment(bat, name), ctx, f"service environment {name}")
    assert env is not None and env.get("status") == "VALID", (
        f"service environment {name} did not settle VALID: {env!r}"
    )
    return arn


def _queue_request(name, policy_arn, env_name):
    return {
        "jobQueueName": name,
        "jobQueueType": "SAGEMAKER_TRAINING",
        "priority": 1,
        "schedulingPolicyArn": policy_arn,
        "serviceEnvironmentOrder": [{"order": 1, "serviceEnvironment": env_name}],
        "tags": _TAGS,
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A quota management service environment serves one quota management queue: a second such
    queue on it is refused with ClientException and not created, while a fresh environment takes it.

    Reference: https://docs.aws.amazon.com/batch/latest/userguide/create-quota-management-resources.html
    """
    bat = ctx.client("batch")
    policy_name = ctx.unique_name("sim2real-qmc-sp-")
    env_name = ctx.unique_name("sim2real-qmc-env-")
    spare_env = ctx.unique_name("sim2real-qmc-env2-")
    first = ctx.unique_name("sim2real-qmc-jq1-")
    second = ctx.unique_name("sim2real-qmc-jq2-")

    policy_arn = bat.create_scheduling_policy(
        name=policy_name,
        quotaSharePolicy={"idleResourceAssignmentStrategy": "FIFO"},
        tags=_TAGS,
    )["arn"]
    ctx.on_cleanup(lambda: _drop_policy(bat, policy_arn))
    env_arn = _new_environment(ctx, bat, env_name)

    first_arn = bat.create_job_queue(**_queue_request(first, policy_arn, env_name))["jobQueueArn"]
    ctx.on_cleanup(lambda: _drop_queue(ctx, bat, first))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:batch:{re.escape(ctx.region)}:{ctx.account}:job-queue/{re.escape(first)}",
        first_arn,
    ), f"job queue ARN has an unexpected form: {first_arn!r}"
    queue = _settle(lambda: _queue(bat, first), ctx, f"job queue {first}")
    assert queue is not None and queue.get("status") == "VALID", (
        f"the first quota management queue did not settle VALID: {queue!r}"
    )

    _new_environment(ctx, bat, spare_env)

    # The refused create would leave a queue behind if accepted; its teardown is registered first.
    ctx.on_cleanup(lambda: _drop_queue(ctx, bat, second))
    got = _refusal(lambda: bat.create_job_queue(**_queue_request(second, policy_arn, env_name)))
    expected = (
        "ClientException",
        f"Service environment {env_arn} is already attached to another quota management "
        f"job queue {first_arn}.",
    )
    assert got == expected, (
        f"a second quota management queue on a connected environment answered {got!r}"
    )
    assert _queue(bat, second) is None, "the refused queue was created anyway"

    still = _queue(bat, first)
    assert still is not None and (still.get("state"), still.get("status")) == ("ENABLED", "VALID"), (
        f"the first queue changed after the refused create: {still!r}"
    )

    bat.create_job_queue(**_queue_request(second, policy_arn, spare_env))
    accepted = _settle(lambda: _queue(bat, second), ctx, f"job queue {second}")
    assert accepted is not None and accepted.get("status") == "VALID", (
        f"the same queue on an unconnected environment did not settle VALID: {accepted!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
