"""put-users-deleted-dataset-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-users-deleted-dataset-rejected"
GROUP = "dataset-lifecycle"
SERVICES = ["personalize-events"]

_USERS_SCHEMA = {
    "type": "record",
    "name": "Users",
    "namespace": "com.amazonaws.personalize.schema",
    "fields": [
        {"name": "USER_ID", "type": "string"},
        {"name": "MEMBERSHIP", "type": ["null", "string"], "categorical": True},
    ],
    "version": "1.0",
}


def _refusal(fn) -> tuple:
    """(HTTP status, code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, at least half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _await(ctx, read, done, what, budget_s=None):
    """Re-read until ``done(read())`` holds, within ``budget_s`` or the time the check has left."""
    cap_s = budget_s
    if budget_s is None:
        cap_s = 1800.0
        budget_s = _budget_s(ctx, cap_s, 90.0)
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            if budget_s < cap_s and value != "CREATE FAILED":
                raise TimeoutError(f"{what} did not happen: the run budget ended first; not graded")
            raise AssertionError(f"{what} did not happen in time; last read {value!r}")
        time.sleep(2)


def _absent(read):
    """A probe that is True once ``read`` answers ResourceNotFoundException."""

    def probe():
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    return probe


def _teardown(undo, then=None):
    """A cleanup running ``undo()``; only ResourceNotFoundException means it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if then is not None:
            then()

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Once a Users dataset is deleted, PutUsers on its ARN is refused with InvalidInputException
    "Invalid datasetArn", although the identical call was accepted while the dataset was ACTIVE.
    """
    ctl = ctx.client("personalize")
    events = ctx.client("personalize-events")
    tag = [{"tagKey": "sim2real", "tagValue": CHECK}]

    group_arn = ctl.create_dataset_group(name=ctx.unique_name("sim2real-pe-ud-"), tags=tag)[
        "datasetGroupArn"
    ]
    group_gone = _absent(lambda: ctl.describe_dataset_group(datasetGroupArn=group_arn))
    ctx.on_cleanup(
        _teardown(
            lambda: ctl.delete_dataset_group(datasetGroupArn=group_arn),
            lambda: _await(ctx, group_gone, bool, "dataset group deletion", 45.0),
        )
    )
    _await(
        ctx,
        lambda: ctl.describe_dataset_group(datasetGroupArn=group_arn)["datasetGroup"]["status"],
        lambda s: s == "ACTIVE",
        "dataset group activation",
    )

    schema_arn = ctl.create_schema(
        name=ctx.unique_name("sim2real-pe-ud-users-"), schema=json.dumps(_USERS_SCHEMA)
    )["schemaArn"]
    ctx.on_cleanup(_teardown(lambda: ctl.delete_schema(schemaArn=schema_arn)))

    dataset_arn = ctl.create_dataset(
        name=ctx.unique_name("sim2real-pe-ud-ds-"),
        datasetGroupArn=group_arn,
        datasetType="Users",
        schemaArn=schema_arn,
        tags=tag,
    )["datasetArn"]
    dataset_gone = _absent(lambda: ctl.describe_dataset(datasetArn=dataset_arn))
    ctx.on_cleanup(
        _teardown(
            lambda: ctl.delete_dataset(datasetArn=dataset_arn),
            lambda: _await(ctx, dataset_gone, bool, "Users dataset deletion", 45.0),
        )
    )
    _await(
        ctx,
        lambda: ctl.describe_dataset(datasetArn=dataset_arn)["dataset"]["status"],
        lambda s: s == "ACTIVE",
        "Users dataset activation",
    )

    users = [{"userId": "member-7", "properties": json.dumps({"membership": "gold"})}]
    accepted = events.put_users(datasetArn=dataset_arn, users=users)
    status = accepted["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"PutUsers on the ACTIVE Users dataset answered HTTP {status!r}, not 200"

    ctl.delete_dataset(datasetArn=dataset_arn)
    _await(ctx, dataset_gone, bool, "Users dataset deletion")

    # The write path may learn of the deletion a moment after DescribeDataset does.
    got = None
    for _ in range(10):
        try:
            events.put_users(datasetArn=dataset_arn, users=users)
        except ClientError as exc:
            err = exc.response["Error"]
            got = (exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err["Message"])
            break
        time.sleep(2)
    if got is None:
        got = _refusal(lambda: events.put_users(datasetArn=dataset_arn, users=users))
    assert got == (400, "InvalidInputException", "Invalid datasetArn"), (
        f"PutUsers on the deleted Users dataset answered {got!r}"
    )

    ctl.delete_dataset_group(datasetGroupArn=group_arn)
    _await(ctx, group_gone, bool, "dataset group deletion")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
