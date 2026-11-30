"""put-users-after-dataset-deleted-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-users-after-dataset-deleted-rejected"
GROUP = "dataset-lifecycle"
SERVICES = ["personalize-events"]

_USER_COLUMNS = [
    {"name": "USER_ID", "type": "string"},
    {"name": "PLAN", "type": ["null", "string"], "categorical": True},
]
_GONE_WAIT_S = 600
_NOT_FOUND = "ResourceNotFoundException"


def _rejection(op) -> dict:
    """``op``'s ClientError as its Error dict; an accepted ``op`` raises AssertionError."""
    try:
        reply = op()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"this call should have been refused; it returned {reply!r}")


def _settled(describe, label, budget_s=300) -> dict:
    """Bounded poll of ``describe()`` until its status is ACTIVE or CREATE FAILED."""
    end = time.monotonic() + budget_s
    while True:
        current = describe()
        if current["status"] in ("ACTIVE", "CREATE FAILED"):
            return current
        if time.monotonic() > end:
            raise AssertionError(f"{label} did not settle in {budget_s}s: {current['status']!r}")
        time.sleep(2)


def _absent(ctx, describe, label) -> dict:
    """Poll ``describe()`` until it raises not-found, and return that error."""
    left = ctx.time_left()
    end = time.monotonic() + (min(_GONE_WAIT_S, left) if left else _GONE_WAIT_S)
    while True:
        try:
            describe()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _NOT_FOUND:
                return exc.response["Error"]
            raise
        if time.monotonic() > end:
            raise AssertionError(f"{label} still readable when the wait for its delete ran out")
        time.sleep(2)


def _remove(ctx, delete, describe, label) -> None:
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _NOT_FOUND:
            raise
    _absent(ctx, describe, label)


def _users_dataset(ctx, pz, group_arn, schema_arn) -> str:
    arn = pz.create_dataset(
        name=ctx.unique_name("sim2real-pevt-del-ds-"),
        datasetGroupArn=group_arn,
        datasetType="Users",
        schemaArn=schema_arn,
        tags=[{"tagKey": "sim2real", "tagValue": CHECK}],
    )["datasetArn"]
    ctx.on_cleanup(lambda a=arn: _remove(
        ctx, lambda: pz.delete_dataset(datasetArn=a),
        lambda: pz.describe_dataset(datasetArn=a), "Users dataset"))
    state = _settled(lambda: pz.describe_dataset(datasetArn=arn)["dataset"], "Users dataset")
    assert state["status"] == "ACTIVE", f"Users dataset ended {state['status']!r}"
    return arn


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Once a Users dataset is deleted, PutUsers to its ARN is refused with InvalidInputException
    "Invalid datasetArn"; a new Users dataset in the same group takes the same ARN and accepts it.

    Reference: https://docs.aws.amazon.com/personalize/latest/dg/delete-dataset.html
    """
    pz = ctx.client("personalize")
    pe = ctx.client("personalize-events")

    schema_arn = pz.create_schema(
        name=ctx.unique_name("sim2real-pevt-del-sch-"),
        schema=json.dumps({
            "type": "record",
            "name": "Users",
            "namespace": "com.amazonaws.personalize.schema",
            "fields": _USER_COLUMNS,
            "version": "1.0",
        }),
    )["schemaArn"]
    ctx.on_cleanup(lambda a=schema_arn: _remove(
        ctx, lambda: pz.delete_schema(schemaArn=a),
        lambda: pz.describe_schema(schemaArn=a), "schema"))

    group_arn = pz.create_dataset_group(
        name=ctx.unique_name("sim2real-pevt-del-grp-"),
        tags=[{"tagKey": "sim2real", "tagValue": CHECK}],
    )["datasetGroupArn"]
    ctx.on_cleanup(lambda a=group_arn: _remove(
        ctx, lambda: pz.delete_dataset_group(datasetGroupArn=a),
        lambda: pz.describe_dataset_group(datasetGroupArn=a), "dataset group"))
    group = _settled(
        lambda: pz.describe_dataset_group(datasetGroupArn=group_arn)["datasetGroup"],
        "dataset group")
    assert group["status"] == "ACTIVE", f"dataset group ended {group['status']!r}"

    first = _users_dataset(ctx, pz, group_arn, schema_arn)
    batch = [{"userId": "subscriber-9", "properties": json.dumps({"plan": "annual"})}]
    before = pe.put_users(datasetArn=first, users=batch)
    assert before["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"PutUsers on the live dataset was answered {before['ResponseMetadata']!r}"
    )

    pz.delete_dataset(datasetArn=first)
    gone = _absent(ctx, lambda: pz.describe_dataset(datasetArn=first), "deleted Users dataset")
    assert gone["Code"] == _NOT_FOUND, f"describe of the deleted dataset answered {gone!r}"

    err = _rejection(lambda: pe.put_users(datasetArn=first, users=batch))
    got = (err.get("Code"), err.get("Message"))
    assert got == ("InvalidInputException", "Invalid datasetArn"), (
        f"PutUsers on the deleted dataset was refused with {got!r}"
    )

    second = _users_dataset(ctx, pz, group_arn, schema_arn)
    assert second == first, (
        "a recreated Users dataset in the same group took a different ARN than the deleted one"
    )
    after = pe.put_users(datasetArn=second, users=batch)
    assert after["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"PutUsers on the recreated dataset was answered {after['ResponseMetadata']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
