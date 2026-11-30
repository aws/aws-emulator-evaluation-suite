"""put-users-missing-required-schema-attribute-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-users-missing-required-schema-attribute-rejected"
GROUP = "schema-validation"
SERVICES = ["personalize-events"]

# A Users schema whose TIER column is a non-nullable string, so every user must carry it.
_FIELDS = [
    {"name": "USER_ID", "type": "string"},
    {"name": "TIER", "type": "string", "categorical": True},
    {"name": "HOME_REGION", "type": ["null", "string"], "categorical": True},
]
_REQUIRED_PROPERTY = "tier"
_GONE_BUDGET_S = 600


def _refusal(fn) -> dict:
    """The Error dict ``fn`` raises; an accepted call raises AssertionError instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"the call was expected to be refused but was accepted: {result!r}")


def _until(read, ok, what, budget_s=300):
    """Read until ``ok`` holds, bounded by the budget and the check's own time left."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _wait_absent(read, what, ctx, budget_s=_GONE_BUDGET_S):
    """Poll ``read`` until it answers ResourceNotFoundException."""
    left = ctx.time_left()
    limit = min(budget_s, left) if left else budget_s
    deadline = time.monotonic() + limit
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still present after {limit:.0f}s")
        time.sleep(2)


def _drop(delete, read, what, ctx):
    """Delete once, tolerating not-found, then wait until the read reports it gone."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait_absent(read, what, ctx)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutUsers validates each user's properties against the Users schema: a user that omits a
    non-nullable schema column is refused with InvalidInputException naming that column, and
    the same user with the column supplied is accepted.

    Reference: https://docs.aws.amazon.com/personalize/latest/dg/importing-users.html
    """
    pz = ctx.client("personalize")
    pe = ctx.client("personalize-events")

    schema_doc = {
        "type": "record",
        "name": "Users",
        "namespace": "com.amazonaws.personalize.schema",
        "fields": _FIELDS,
        "version": "1.0",
    }
    schema_arn = pz.create_schema(
        name=ctx.unique_name("sim2real-pevt-req-sch-"), schema=json.dumps(schema_doc)
    )["schemaArn"]
    ctx.on_cleanup(lambda a=schema_arn: _drop(
        lambda: pz.delete_schema(schemaArn=a), lambda: pz.describe_schema(schemaArn=a),
        "schema", ctx))

    group_arn = pz.create_dataset_group(
        name=ctx.unique_name("sim2real-pevt-req-grp-"),
        tags=[{"tagKey": "sim2real", "tagValue": CHECK}],
    )["datasetGroupArn"]
    ctx.on_cleanup(lambda a=group_arn: _drop(
        lambda: pz.delete_dataset_group(datasetGroupArn=a),
        lambda: pz.describe_dataset_group(datasetGroupArn=a), "dataset group", ctx))
    group = _until(
        lambda: pz.describe_dataset_group(datasetGroupArn=group_arn)["datasetGroup"],
        lambda g: g["status"] in ("ACTIVE", "CREATE FAILED"), "dataset group ACTIVE")
    assert group["status"] == "ACTIVE", f"dataset group ended {group['status']!r}"

    dataset_arn = pz.create_dataset(
        name=ctx.unique_name("sim2real-pevt-req-ds-"),
        datasetGroupArn=group_arn,
        datasetType="Users",
        schemaArn=schema_arn,
        tags=[{"tagKey": "sim2real", "tagValue": CHECK}],
    )["datasetArn"]
    ctx.on_cleanup(lambda a=dataset_arn: _drop(
        lambda: pz.delete_dataset(datasetArn=a), lambda: pz.describe_dataset(datasetArn=a),
        "Users dataset", ctx))
    dataset = _until(
        lambda: pz.describe_dataset(datasetArn=dataset_arn)["dataset"],
        lambda d: d["status"] in ("ACTIVE", "CREATE FAILED"), "Users dataset ACTIVE")
    assert dataset["status"] == "ACTIVE", f"Users dataset ended {dataset['status']!r}"

    control = pe.put_users(
        datasetArn=dataset_arn,
        users=[{"userId": "reader-001", "properties": json.dumps({"tier": "gold"})}],
    )
    assert control["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"a user carrying every required column was answered {control['ResponseMetadata']!r}"
    )

    missing = {"homeRegion": "north"}
    err = _refusal(lambda: pe.put_users(
        datasetArn=dataset_arn,
        users=[{"userId": "reader-002", "properties": json.dumps(missing)}],
    ))
    expected = (
        "InvalidInputException",
        f"Schema validation failed with {_REQUIRED_PROPERTY}: missing required attribute",
    )
    got = (err.get("Code"), err.get("Message"))
    assert got == expected, f"a user without {_REQUIRED_PROPERTY!r} was refused with {got!r}, expected {expected!r}"

    restored = pe.put_users(
        datasetArn=dataset_arn,
        users=[{
            "userId": "reader-002",
            "properties": json.dumps({**missing, _REQUIRED_PROPERTY: "silver"}),
        }],
    )
    assert restored["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"the same user with {_REQUIRED_PROPERTY!r} added was answered {restored['ResponseMetadata']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
