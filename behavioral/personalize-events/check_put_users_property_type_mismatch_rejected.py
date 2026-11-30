"""put-users-property-type-mismatch-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-users-property-type-mismatch-rejected"
GROUP = "schema-validation"
SERVICES = ["personalize-events"]

# MEMBER_SINCE is a required long column; its property name in PutUsers is the camel-case form.
_SCHEMA_FIELDS = [
    {"name": "USER_ID", "type": "string"},
    {"name": "MEMBER_SINCE", "type": "long"},
]
_LONG_PROPERTY = "memberSince"
_TEARDOWN_BUDGET_S = 600


def _client_error(call) -> dict:
    """Return the Error dict of the ClientError ``call`` raises; raise if it succeeds."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"expected a refusal, got an accepted call: {answer!r}")


def _status_poll(describe, label, budget_s=300):
    """Poll ``describe()`` (a dict with ``status``) to ACTIVE or CREATE FAILED."""
    stop = time.monotonic() + budget_s
    while True:
        item = describe()
        if item["status"] in ("ACTIVE", "CREATE FAILED"):
            return item
        if time.monotonic() > stop:
            raise AssertionError(f"{label} still {item['status']!r} after {budget_s}s")
        time.sleep(2)


def _delete_and_confirm(ctx, delete, describe, label):
    """Delete (not-found tolerated) and poll the describe until it answers not-found."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    remaining = ctx.time_left()
    budget = min(_TEARDOWN_BUDGET_S, remaining) if remaining else _TEARDOWN_BUDGET_S
    stop = time.monotonic() + budget
    while True:
        try:
            describe()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"{label} was not gone after {budget:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutUsers type-checks each property against its schema column: a string sent for a long
    column is refused with InvalidInputException naming the property, while an integer value for
    the same user is accepted.

    Reference: https://docs.aws.amazon.com/personalize/latest/dg/importing-users.html
    """
    personalize = ctx.client("personalize")
    events = ctx.client("personalize-events")

    schema = personalize.create_schema(
        name=ctx.unique_name("sim2real-pevt-typ-sch-"),
        schema=json.dumps({
            "type": "record",
            "name": "Users",
            "namespace": "com.amazonaws.personalize.schema",
            "fields": _SCHEMA_FIELDS,
            "version": "1.0",
        }),
    )["schemaArn"]
    ctx.on_cleanup(lambda arn=schema: _delete_and_confirm(
        ctx, lambda: personalize.delete_schema(schemaArn=arn),
        lambda: personalize.describe_schema(schemaArn=arn), "schema"))

    group = personalize.create_dataset_group(
        name=ctx.unique_name("sim2real-pevt-typ-grp-"),
        tags=[{"tagKey": "sim2real", "tagValue": CHECK}],
    )["datasetGroupArn"]
    ctx.on_cleanup(lambda arn=group: _delete_and_confirm(
        ctx, lambda: personalize.delete_dataset_group(datasetGroupArn=arn),
        lambda: personalize.describe_dataset_group(datasetGroupArn=arn), "dataset group"))
    ready = _status_poll(
        lambda: personalize.describe_dataset_group(datasetGroupArn=group)["datasetGroup"],
        "dataset group")
    assert ready["status"] == "ACTIVE", f"dataset group ended {ready['status']!r}"

    users = personalize.create_dataset(
        name=ctx.unique_name("sim2real-pevt-typ-ds-"),
        datasetGroupArn=group,
        datasetType="Users",
        schemaArn=schema,
        tags=[{"tagKey": "sim2real", "tagValue": CHECK}],
    )["datasetArn"]
    ctx.on_cleanup(lambda arn=users: _delete_and_confirm(
        ctx, lambda: personalize.delete_dataset(datasetArn=arn),
        lambda: personalize.describe_dataset(datasetArn=arn), "Users dataset"))
    ready = _status_poll(
        lambda: personalize.describe_dataset(datasetArn=users)["dataset"], "Users dataset")
    assert ready["status"] == "ACTIVE", f"Users dataset ended {ready['status']!r}"

    well_typed = events.put_users(
        datasetArn=users,
        users=[{"userId": "patron-a", "properties": json.dumps({_LONG_PROPERTY: 1700000000})}],
    )
    assert well_typed["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"an integer {_LONG_PROPERTY!r} was answered {well_typed['ResponseMetadata']!r}"
    )

    error = _client_error(lambda: events.put_users(
        datasetArn=users,
        users=[{"userId": "patron-b", "properties": json.dumps({_LONG_PROPERTY: "last spring"})}],
    ))
    observed = (error.get("Code"), error.get("Message"))
    # The refusal names the column by its property name folded to lower case.
    wanted = (
        "InvalidInputException",
        f"Schema validation failed with {_LONG_PROPERTY.lower()}: type mismatch",
    )
    assert observed == wanted, f"a string {_LONG_PROPERTY!r} was refused with {observed!r}, expected {wanted!r}"

    corrected = events.put_users(
        datasetArn=users,
        users=[{"userId": "patron-b", "properties": json.dumps({_LONG_PROPERTY: 1600000000})}],
    )
    assert corrected["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"patron-b with an integer {_LONG_PROPERTY!r} was answered {corrected['ResponseMetadata']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
