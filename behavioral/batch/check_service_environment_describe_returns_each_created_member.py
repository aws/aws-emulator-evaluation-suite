"""service-environment-describe-returns-each-created-member."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "service-environment-describe-returns-each-created-member"
GROUP = "service-environment"
SERVICES = ["batch"]

_LIMITS = [{"maxCapacity": 3, "capacityUnit": "NUM_INSTANCES"}]
_TAGS = {"sim2real": "service-environment-members", "Team": "ml-research", "empty-value": ""}


def _wait_for(read, done, *, what, budget_s=240.0):
    """Re-read until ``done(value)`` holds; raise naming the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _row(batch, ref):
    rows = batch.describe_service_environments(serviceEnvironments=[ref])["serviceEnvironments"]
    return rows[0] if rows else None


def _delete_retrying(batch, arn, *, budget_s=180.0):
    """DeleteServiceEnvironment, repeated with backoff while the disable is still settling."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    for _ in range(10):
        try:
            batch.delete_service_environment(serviceEnvironment=arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ClientException" or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)
    batch.delete_service_environment(serviceEnvironment=arn)


def _retire(batch, arn):
    if _row(batch, arn) is None:
        return
    batch.update_service_environment(serviceEnvironment=arn, state="DISABLED")
    _wait_for(lambda: _row(batch, arn), lambda r: r is None or r["status"] in ("VALID", "INVALID"),
              what="service environment settled after disable")
    _delete_retrying(batch, arn)
    _wait_for(lambda: _row(batch, arn), lambda r: r is None or r["status"] == "DELETED",
              what="service environment deleted", budget_s=300.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeServiceEnvironments, by name and by ARN, returns the name, type, state, capacity
    limits and tags CreateServiceEnvironment was given, and ListTagsForResource agrees on the tags."""
    batch = ctx.client("batch")
    name = ctx.unique_name("sim2real-semembers-")
    created = batch.create_service_environment(
        serviceEnvironmentName=name,
        serviceEnvironmentType="SAGEMAKER_TRAINING",
        state="ENABLED",
        capacityLimits=_LIMITS,
        tags=_TAGS,
    )
    arn = created["serviceEnvironmentArn"]
    ctx.on_cleanup(lambda a=arn: _retire(batch, a))
    shape = rf"arn:aws[a-z-]*:batch:{re.escape(ctx.region)}:{ctx.account}:service-environment/{re.escape(name)}"
    assert re.fullmatch(shape, arn), "created serviceEnvironmentArn is not a service-environment ARN for the new name"
    assert created["serviceEnvironmentName"] == name, f"create echoed name {created['serviceEnvironmentName']!r}"

    by_arn = _wait_for(lambda: _row(batch, arn), lambda r: r is not None and r["status"] == "VALID",
                       what="service environment VALID")
    assert by_arn["serviceEnvironmentArn"] == arn, "described ARN differs from the created one"
    assert by_arn["serviceEnvironmentName"] == name, f"described name {by_arn['serviceEnvironmentName']!r}"
    assert by_arn["serviceEnvironmentType"] == "SAGEMAKER_TRAINING", (
        f"described type {by_arn['serviceEnvironmentType']!r}"
    )
    assert by_arn["state"] == "ENABLED", f"described state {by_arn['state']!r}"
    assert by_arn["capacityLimits"] == _LIMITS, f"described capacityLimits {by_arn['capacityLimits']!r}"
    assert by_arn["tags"] == _TAGS, f"described tags {by_arn['tags']!r}"

    by_name = _row(batch, name)
    assert by_name == by_arn, f"describing by name gave {by_name!r}, by ARN {by_arn!r}"

    listed = batch.list_tags_for_resource(resourceArn=arn)["tags"]
    assert listed == _TAGS, f"ListTagsForResource returned {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
