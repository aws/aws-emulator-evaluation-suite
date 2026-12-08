"""users-schema-replacement-dropping-a-field-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "users-schema-replacement-dropping-a-field-rejected"
GROUP = "dataset-schema"
SERVICES = ["personalize"]

_RESOURCE_WAIT_S = 240.0
_TAG = {"tagKey": "sim2real", "tagValue": CHECK}


def _users_schema(*fields):
    """A Users schema with USER_ID and the given (name, avro type) metadata fields."""
    return json.dumps({
        "type": "record",
        "name": "Users",
        "namespace": "com.amazonaws.personalize.schema",
        "fields": [{"name": "USER_ID", "type": "string"}]
        + [{"name": n, "type": t, "categorical": True} for n, t in fields],
        "version": "1.0",
    })


def _budget_s(ctx, cap_s):
    """A wait's timeout: cap_s, held under the runner's remaining time with a 20 s floor."""
    left = ctx.time_left()
    return cap_s if left is None else max(20.0, min(cap_s, left - 30.0))


def _wait_for(read, done, *, timeout_s, what):
    """Re-read until done(value) holds; raise naming the last value when timeout_s runs out."""
    deadline = time.monotonic() + timeout_s
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {timeout_s:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 2.0)


def _gone(read, *, timeout_s, what):
    def probe():
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _wait_for(probe, bool, timeout_s=timeout_s, what=f"{what} deleted")


def _teardown(undo):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_undo


def _refusal(fn):
    """(code, message) of the error fn raises; an unexpected success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Users dataset refuses a replacement schema that omits one of its current fields and keeps
    its schema, while a replacement that keeps every field and adds a nullable one is applied.

    Reference: https://docs.aws.amazon.com/personalize/latest/dg/updating-dataset-schema.html
    """
    personalize = ctx.client("personalize")

    group_name = ctx.unique_name("sim2real-behav-pz-dg-")[:63]
    group_arn = personalize.create_dataset_group(name=group_name, tags=[_TAG])["datasetGroupArn"]

    def _delete_group():
        personalize.delete_dataset_group(datasetGroupArn=group_arn)
        _gone(lambda: personalize.describe_dataset_group(datasetGroupArn=group_arn),
              timeout_s=_RESOURCE_WAIT_S, what="dataset group")

    ctx.on_cleanup(_teardown(_delete_group))
    _wait_for(lambda: personalize.describe_dataset_group(datasetGroupArn=group_arn)["datasetGroup"]["status"],
              lambda s: s == "ACTIVE", timeout_s=_budget_s(ctx, _RESOURCE_WAIT_S), what="dataset group ACTIVE")

    schemas = {}
    for label, fields in (
        ("current", [("PLAN", "string"), ("LOCALE", "string")]),
        ("dropped", [("PLAN", "string")]),
        ("superset", [("PLAN", "string"), ("LOCALE", "string"), ("COHORT", ["null", "string"])]),
    ):
        name = ctx.unique_name(f"sim2real-behav-pz-{label}-")[:63]
        arn = personalize.create_schema(name=name, schema=_users_schema(*fields))["schemaArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: personalize.delete_schema(schemaArn=a)))
        schemas[label] = arn

    dataset_name = ctx.unique_name("sim2real-behav-pz-ds-")[:63]
    dataset_arn = personalize.create_dataset(
        name=dataset_name, datasetGroupArn=group_arn, schemaArn=schemas["current"], datasetType="Users",
        tags=[_TAG],
    )["datasetArn"]

    def _delete_dataset():
        personalize.delete_dataset(datasetArn=dataset_arn)
        _gone(lambda: personalize.describe_dataset(datasetArn=dataset_arn),
              timeout_s=_RESOURCE_WAIT_S, what="dataset")

    ctx.on_cleanup(_teardown(_delete_dataset))
    _wait_for(lambda: personalize.describe_dataset(datasetArn=dataset_arn)["dataset"]["status"],
              lambda s: s == "ACTIVE", timeout_s=_budget_s(ctx, _RESOURCE_WAIT_S), what="dataset ACTIVE")

    got = _refusal(lambda: personalize.update_dataset(datasetArn=dataset_arn, schemaArn=schemas["dropped"]))
    # The message names the omitted field in lower case.
    expected = ("InvalidInputException",
                "Missing field(s) in new schema: [locale]. Deletion of schema fields is not supported yet.")
    assert got == expected, f"dropping LOCALE was answered {got!r}"

    after_refusal = personalize.describe_dataset(datasetArn=dataset_arn)["dataset"]
    assert after_refusal["schemaArn"] == schemas["current"], (
        f"the refused replacement changed the dataset schema: {after_refusal!r}"
    )
    assert "latestDatasetUpdate" not in after_refusal, (
        f"the refused replacement left an update record: {after_refusal['latestDatasetUpdate']!r}"
    )

    updated = personalize.update_dataset(datasetArn=dataset_arn, schemaArn=schemas["superset"])
    assert updated["datasetArn"] == dataset_arn, f"UpdateDataset answered {updated!r}"
    final = _wait_for(
        lambda: personalize.describe_dataset(datasetArn=dataset_arn)["dataset"],
        lambda d: d.get("latestDatasetUpdate", {}).get("status") == "ACTIVE" and d["status"] == "ACTIVE",
        timeout_s=_budget_s(ctx, _RESOURCE_WAIT_S), what="superset schema update ACTIVE",
    )
    assert final["schemaArn"] == schemas["superset"], f"dataset schema after the update: {final!r}"
    assert final["latestDatasetUpdate"]["schemaArn"] == schemas["superset"], (
        f"latestDatasetUpdate after the update: {final['latestDatasetUpdate']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
