"""put-users-user-id-property-key-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-users-user-id-property-key-rejected"
GROUP = "reserved-properties"
SERVICES = ["personalize-events"]

_LABEL = [{"tagKey": "sim2real", "tagValue": CHECK}]
_GONE = "ResourceNotFoundException"
_RESERVED_MESSAGE = (
    "userid is not allowed in properties. Please refer to documentation to include userid"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 30.0))


def _until(read, done, budget_s: float, what: str):
    """Poll ``read()`` every 2 s until ``done`` holds for its value; raise when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget_s:.0f}s")
        time.sleep(2)


def _delete_and_wait(delete, describe, budget_s: float, what: str) -> None:
    """Delete, then poll ``describe`` until it answers not-found, so dependants go after."""
    delete()
    deadline = time.monotonic() + budget_s
    while True:
        try:
            describe()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _GONE:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still present {budget_s:.0f}s after its delete")
        time.sleep(2)


def _refusal(fn):
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _arn_is(ctx, arn: str, resource: str, what: str) -> None:
    """Assert ``arn`` is this account's and Region's Personalize ARN for ``resource``."""
    pattern = (
        rf"arn:[^:]+:personalize:{re.escape(ctx.region)}:{re.escape(ctx.account)}:{resource}"
    )
    assert re.fullmatch(pattern, arn or ""), f"{what} returned {arn!r}, expected {pattern}"


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutUsers on an ACTIVE Users dataset refuses a user whose properties carry a userId key,
    since the user's id belongs only in the userId member; the same user without it is accepted.
    """
    personalize = ctx.client("personalize")
    events = ctx.client("personalize-events")

    group_name = ctx.unique_name("sim2real-behav-pvu-")
    group_arn = personalize.create_dataset_group(name=group_name, tags=_LABEL)["datasetGroupArn"]
    ctx.on_cleanup(_teardown(
        lambda a=group_arn: _delete_and_wait(
            lambda: personalize.delete_dataset_group(datasetGroupArn=a),
            lambda: personalize.describe_dataset_group(datasetGroupArn=a),
            240.0, "dataset group"),
        _GONE,
    ))
    _arn_is(ctx, group_arn, f"dataset-group/{re.escape(group_name)}", "CreateDatasetGroup")
    _until(
        lambda: personalize.describe_dataset_group(datasetGroupArn=group_arn)["datasetGroup"]["status"],
        lambda s: s == "ACTIVE", _budget(ctx, 240.0), "dataset group",
    )

    schema_doc = {
        "type": "record",
        "name": "Users",
        "namespace": "com.amazonaws.personalize.schema",
        "fields": [
            {"name": "USER_ID", "type": "string"},
            {"name": "PLAN_TIER", "type": "string", "categorical": True},
        ],
        "version": "1.0",
    }
    schema_name = ctx.unique_name("sim2real-behav-pvu-sch-")
    schema_arn = personalize.create_schema(
        name=schema_name, schema=json.dumps(schema_doc)
    )["schemaArn"]
    ctx.on_cleanup(_teardown(
        lambda a=schema_arn: personalize.delete_schema(schemaArn=a), _GONE
    ))
    _arn_is(ctx, schema_arn, f"schema/{re.escape(schema_name)}", "CreateSchema")

    dataset_arn = personalize.create_dataset(
        name=ctx.unique_name("sim2real-behav-pvu-ds-"),
        datasetGroupArn=group_arn,
        datasetType="Users",
        schemaArn=schema_arn,
        tags=_LABEL,
    )["datasetArn"]
    ctx.on_cleanup(_teardown(
        lambda a=dataset_arn: _delete_and_wait(
            lambda: personalize.delete_dataset(datasetArn=a),
            lambda: personalize.describe_dataset(datasetArn=a),
            180.0, "Users dataset"),
        _GONE,
    ))
    _arn_is(ctx, dataset_arn, f"dataset/{re.escape(group_name)}/USERS", "CreateDataset")
    _until(
        lambda: personalize.describe_dataset(datasetArn=dataset_arn)["dataset"]["status"],
        lambda s: s == "ACTIVE", _budget(ctx, 300.0), "Users dataset",
    )

    user_id = "subscriber-0042"
    plain = json.dumps({"planTier": "standard"})
    with_id = json.dumps({"planTier": "standard", "userId": user_id})

    def _put(properties: str):
        return events.put_users(
            datasetArn=dataset_arn, users=[{"userId": user_id, "properties": properties}]
        )

    before = _put(plain)
    assert before["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"the user without a userId property answered "
        f"{before['ResponseMetadata']['HTTPStatusCode']!r}, expected 200"
    )

    got = _refusal(lambda: _put(with_id))
    assert got == ("InvalidInputException", _RESERVED_MESSAGE), (
        f"a userId key in the user's properties answered {got!r}, expected "
        f"{('InvalidInputException', _RESERVED_MESSAGE)!r}"
    )

    after = _put(plain)
    assert after["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"the same user without the userId property answered "
        f"{after['ResponseMetadata']['HTTPStatusCode']!r} after the refusal, expected 200"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
