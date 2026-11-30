"""put-items-deleted-dataset-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-items-deleted-dataset-rejected"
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

_ITEMS_SCHEMA = {
    "type": "record",
    "name": "Items",
    "namespace": "com.amazonaws.personalize.schema",
    "fields": [
        {"name": "ITEM_ID", "type": "string"},
        {"name": "GENRE", "type": ["null", "string"], "categorical": True},
    ],
    "version": "1.0",
}


def _group(ctx, ctl, tag, prefix):
    """An ACTIVE dataset group of the check's own, deleted (and waited out) in cleanup."""
    arn = ctl.create_dataset_group(name=ctx.unique_name(prefix), tags=tag)["datasetGroupArn"]
    gone = _absent(lambda: ctl.describe_dataset_group(datasetGroupArn=arn))
    ctx.on_cleanup(
        _teardown(
            lambda: ctl.delete_dataset_group(datasetGroupArn=arn),
            lambda: _await(ctx, gone, bool, "dataset group deletion", 45.0),
        )
    )
    _await(
        ctx,
        lambda: ctl.describe_dataset_group(datasetGroupArn=arn)["datasetGroup"]["status"],
        lambda s: s == "ACTIVE",
        "dataset group activation",
    )
    return arn, gone


def _dataset(ctx, ctl, tag, group_arn, kind, schema, prefix):
    """An ACTIVE dataset of ``kind`` with its own schema, both deleted in cleanup."""
    schema_arn = ctl.create_schema(
        name=ctx.unique_name(prefix + "s-"), schema=json.dumps(schema)
    )["schemaArn"]
    ctx.on_cleanup(_teardown(lambda: ctl.delete_schema(schemaArn=schema_arn)))
    arn = ctl.create_dataset(
        name=ctx.unique_name(prefix + "d-"),
        datasetGroupArn=group_arn,
        datasetType=kind,
        schemaArn=schema_arn,
        tags=tag,
    )["datasetArn"]
    gone = _absent(lambda: ctl.describe_dataset(datasetArn=arn))
    ctx.on_cleanup(
        _teardown(
            lambda: ctl.delete_dataset(datasetArn=arn),
            lambda: _await(ctx, gone, bool, f"{kind} dataset deletion", 45.0),
        )
    )
    return arn, gone


def _active(ctx, ctl, arn, kind):
    _await(
        ctx,
        lambda: ctl.describe_dataset(datasetArn=arn)["dataset"]["status"],
        lambda s: s == "ACTIVE",
        f"{kind} dataset activation",
    )


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Deleting the Items dataset makes PutItems on its ARN fail with InvalidInputException
    "Invalid datasetArn", while PutUsers on the group's surviving Users dataset is still accepted.
    """
    ctl = ctx.client("personalize")
    events = ctx.client("personalize-events")
    tag = [{"tagKey": "sim2real", "tagValue": CHECK}]
    group_arn, group_gone = _group(ctx, ctl, tag, "sim2real-pe-id-")
    users_arn, users_gone = _dataset(ctx, ctl, tag, group_arn, "Users", _USERS_SCHEMA, "sim2real-pe-id-u")
    items_arn, items_gone = _dataset(ctx, ctl, tag, group_arn, "Items", _ITEMS_SCHEMA, "sim2real-pe-id-i")
    _active(ctx, ctl, users_arn, "Users")
    _active(ctx, ctl, items_arn, "Items")

    items = [{"itemId": "film-42", "properties": json.dumps({"genre": "Drama|Comedy"})}]
    users = [{"userId": "viewer-3", "properties": json.dumps({"membership": "silver"})}]
    status = events.put_items(datasetArn=items_arn, items=items)["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"PutItems on the ACTIVE Items dataset answered HTTP {status!r}, not 200"

    ctl.delete_dataset(datasetArn=items_arn)
    _await(ctx, items_gone, bool, "Items dataset deletion")

    # The write path may learn of the deletion a moment after DescribeDataset does.
    got = None
    for _ in range(10):
        try:
            events.put_items(datasetArn=items_arn, items=items)
        except ClientError as exc:
            err = exc.response["Error"]
            got = (exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err["Message"])
            break
        time.sleep(2)
    if got is None:
        got = _refusal(lambda: events.put_items(datasetArn=items_arn, items=items))
    assert got == (400, "InvalidInputException", "Invalid datasetArn"), (
        f"PutItems on the deleted Items dataset answered {got!r}"
    )

    sibling = events.put_users(datasetArn=users_arn, users=users)["ResponseMetadata"]["HTTPStatusCode"]
    assert sibling == 200, (
        f"PutUsers on the Users dataset left in the group answered HTTP {sibling!r}, not 200"
    )
    listed = [
        d["datasetType"]
        for page in ctl.get_paginator("list_datasets").paginate(datasetGroupArn=group_arn)
        for d in page["datasets"]
    ]
    assert listed == ["USERS"], f"the group lists dataset types {listed!r}, expected only USERS"

    ctl.delete_dataset(datasetArn=users_arn)
    _await(ctx, users_gone, bool, "Users dataset deletion")
    ctl.delete_dataset_group(datasetGroupArn=group_arn)
    _await(ctx, group_gone, bool, "dataset group deletion")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
