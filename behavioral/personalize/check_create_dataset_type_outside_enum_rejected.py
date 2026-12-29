"""create-dataset-type-outside-enum-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-dataset-type-outside-enum-rejected"
GROUP = "dataset-validation"
SERVICES = ["personalize"]

_INTERACTIONS_SCHEMA = json.dumps({
    "type": "record",
    "name": "Interactions",
    "namespace": "com.amazonaws.personalize.schema",
    "fields": [
        {"name": "USER_ID", "type": "string"},
        {"name": "ITEM_ID", "type": "string"},
        {"name": "TIMESTAMP", "type": "long"},
    ],
    "version": "1.0",
})
_GONE = "ResourceNotFoundException"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until_status(ctx, read, want: str, what: str) -> dict:
    """Poll ``read()`` until its status is ``want``; a failed status or the deadline raises."""
    left = ctx.time_left()
    cap = 240.0 if left is None else max(5.0, min(240.0, left - 90.0))
    deadline = time.monotonic() + cap
    while True:
        item = read()
        if item["status"] == want:
            return item
        if "FAILED" in item["status"]:
            raise AssertionError(f"{what} reached {item['status']!r}: {item.get('failureReason')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {item['status']!r} after {cap:.0f}s")
        time.sleep(2)


def _delete_and_wait(delete, read, what: str) -> None:
    """Delete, then poll ``read()`` until it answers not-found."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _GONE:
            return
        raise
    deadline = time.monotonic() + 55.0
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _GONE:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still readable 55s after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateDataset refuses a datasetType outside its five values and creates nothing, while the
    same request with a listed type in lower case is accepted and stored in its canonical form.

    Reference: https://docs.aws.amazon.com/personalize/latest/dg/API_CreateDataset.html
    """
    pz = ctx.client("personalize")
    arn_prefix = rf"arn:[^:]+:personalize:{re.escape(ctx.region)}:{ctx.account}:"
    group_name = ctx.unique_name("sim2real-pzdt-grp-")
    schema_name = ctx.unique_name("sim2real-pzdt-sch-")
    refused_name = ctx.unique_name("sim2real-pzdt-bad-")
    accepted_name = ctx.unique_name("sim2real-pzdt-ok-")
    marker = [{"tagKey": "sim2real", "tagValue": CHECK}]
    bad_type = "Clicks"  # fits the member's ^[A-Za-z_]+$ pattern but names no dataset type

    group_arn = pz.create_dataset_group(name=group_name, tags=marker)["datasetGroupArn"]
    ctx.on_cleanup(lambda g=group_arn: _delete_and_wait(
        lambda: pz.delete_dataset_group(datasetGroupArn=g),
        lambda: pz.describe_dataset_group(datasetGroupArn=g), "dataset group"))
    assert re.fullmatch(rf"{arn_prefix}dataset-group/{re.escape(group_name)}", group_arn), (
        f"CreateDatasetGroup answered ARN {group_arn!r} for group {group_name!r}"
    )
    _until_status(ctx, lambda: pz.describe_dataset_group(datasetGroupArn=group_arn)["datasetGroup"],
                  "ACTIVE", "dataset group")

    schema_arn = pz.create_schema(name=schema_name, schema=_INTERACTIONS_SCHEMA)["schemaArn"]
    ctx.on_cleanup(_teardown(lambda s=schema_arn: pz.delete_schema(schemaArn=s), _GONE))
    assert re.fullmatch(rf"{arn_prefix}schema/{re.escape(schema_name)}", schema_arn), (
        f"CreateSchema answered ARN {schema_arn!r} for schema {schema_name!r}"
    )

    # A dataset the refused call might wrongly create would sit at the group's CLICKS slot.
    stray_arn = f"{group_arn.replace(':dataset-group/', ':dataset/')}/{bad_type.upper()}"
    ctx.on_cleanup(lambda d=stray_arn: _delete_and_wait(
        lambda: pz.delete_dataset(datasetArn=d),
        lambda: pz.describe_dataset(datasetArn=d), "stray dataset"))
    got = _refusal(lambda: pz.create_dataset(
        name=refused_name, datasetGroupArn=group_arn, schemaArn=schema_arn,
        datasetType=bad_type, tags=marker))
    want = ("InvalidInputException", f"{bad_type} is not a valid dataset type")
    assert got == want, f"datasetType {bad_type!r} answered {got!r}, expected {want!r}"

    listed = [d for page in pz.get_paginator("list_datasets").paginate(datasetGroupArn=group_arn)
              for d in page["datasets"]]
    assert listed == [], f"the group lists datasets after the refused create: {listed!r}"

    # Positive control: the documented value, sent in lower case.
    dataset_arn = pz.create_dataset(
        name=accepted_name, datasetGroupArn=group_arn, schemaArn=schema_arn,
        datasetType="interactions", tags=marker)["datasetArn"]
    ctx.on_cleanup(lambda d=dataset_arn: _delete_and_wait(
        lambda: pz.delete_dataset(datasetArn=d),
        lambda: pz.describe_dataset(datasetArn=d), "dataset"))
    assert re.fullmatch(rf"{arn_prefix}dataset/{re.escape(group_name)}/INTERACTIONS",
                        dataset_arn), (
        f"lower-case interactions dataset got ARN {dataset_arn!r} in group {group_name!r}"
    )

    ds = _until_status(ctx, lambda: pz.describe_dataset(datasetArn=dataset_arn)["dataset"],
                       "ACTIVE", "dataset")
    got_ds = (ds["name"], ds["datasetType"], ds["datasetGroupArn"], ds["schemaArn"])
    want_ds = (accepted_name, "INTERACTIONS", group_arn, schema_arn)
    assert got_ds == want_ds, f"accepted dataset reads {got_ds!r}, expected {want_ds!r}"

    # The listing may trail the dataset's own status, so poll until it names the dataset.
    deadline = time.monotonic() + 60.0
    while True:
        names = sorted(d["name"] for page in pz.get_paginator("list_datasets").paginate(
            datasetGroupArn=group_arn) for d in page["datasets"])
        if accepted_name in names or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert names == [accepted_name], f"the group lists {names!r}, expected only {accepted_name!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
