"""second-event-tracker-rejected-until-delete-frees-dataset-group."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "second-event-tracker-rejected-until-delete-frees-dataset-group"
GROUP = "event-trackers"
SERVICES = ["personalize"]

_SCHEMA = json.dumps({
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
# A delete finishes in the background; its teardown waits at least this long for not-found.
_TEARDOWN_FLOOR_S = 300


def _refusal(fn):
    """(code, message) of the ClientError fn() raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _masked(refusal, arn):
    """(code, message) with the run's own ARN masked as {arn}, so the message grades as a template."""
    code, message = refusal
    return code, (message or "").replace(arn, "{arn}")


def _wait_s(ctx, timeout_s, floor_s=1.0):
    """A wait's length: timeout_s, held 5 s inside what the runner has left, never below floor_s."""
    left = ctx.time_left()
    return timeout_s if left is None else max(floor_s, min(timeout_s, left - 5.0))


def _poll(read, done, what, timeout_s):
    """Read until done(value) holds; raise naming the last value when timeout_s runs out."""
    deadline = time.monotonic() + timeout_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not hold within {timeout_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _status_or_gone(describe, key):
    """The resource's status, or the not-found code once it no longer exists."""
    try:
        return describe()[key]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _GONE:
            return _GONE
        raise


def _delete_and_wait(ctx, delete, describe, key):
    """A teardown that deletes once and waits until the resource reads as not found."""

    def undo():
        _unless_gone(delete)()
        _poll(lambda: _status_or_gone(describe, key), lambda s: s == _GONE,
              f"deletion of the {key}", _wait_s(ctx, timeout_s=600, floor_s=_TEARDOWN_FLOOR_S))

    return undo


def _unless_gone(undo):
    """A teardown running undo(); only the not-found code means the resource is already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _GONE:
                raise

    return run_undo


def _tracker_arns(p, group_arn):
    """Every event tracker ARN listed for the dataset group, across pages."""
    pages = p.get_paginator("list_event_trackers").paginate(datasetGroupArn=group_arn)
    return {t["eventTrackerArn"] for page in pages for t in page["eventTrackers"]}


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """A dataset group holds one event tracker: a second create is refused, and deleting the first
    frees the group for the same create while its Item interactions dataset stays ACTIVE.
    """
    p = ctx.client("personalize")
    marker = [{"tagKey": "sim2real", "tagValue": CHECK}]
    group_name = ctx.unique_name("sim2real-behav-evt-dg-")
    schema_name = ctx.unique_name("sim2real-behav-evt-sc-")
    dataset_name = ctx.unique_name("sim2real-behav-evt-ds-")
    first_name = ctx.unique_name("sim2real-behav-evt-a-")
    second_name = ctx.unique_name("sim2real-behav-evt-b-")
    arn_head = rf"arn:[a-z-]+:personalize:{re.escape(ctx.region)}:\d{{12}}:"

    group_arn = p.create_dataset_group(name=group_name, tags=marker)["datasetGroupArn"]
    ctx.on_cleanup(_delete_and_wait(
        ctx, lambda: p.delete_dataset_group(datasetGroupArn=group_arn),
        lambda: p.describe_dataset_group(datasetGroupArn=group_arn), "datasetGroup"))
    assert re.fullmatch(arn_head + "dataset-group/" + re.escape(group_name), group_arn), (
        f"dataset group ARN has an unexpected shape: {group_arn!r}")
    group = _poll(lambda: _status_or_gone(lambda: p.describe_dataset_group(
        datasetGroupArn=group_arn), "datasetGroup"),
        lambda s: s == "ACTIVE", "dataset group ACTIVE",
        _wait_s(ctx, timeout_s=300))
    assert group == "ACTIVE", f"dataset group ended in {group!r}, expected ACTIVE"

    schema_arn = p.create_schema(name=schema_name, schema=_SCHEMA)["schemaArn"]
    ctx.on_cleanup(_unless_gone(lambda: p.delete_schema(schemaArn=schema_arn)))
    assert re.fullmatch(arn_head + "schema/" + re.escape(schema_name), schema_arn), (
        f"schema ARN has an unexpected shape: {schema_arn!r}")

    dataset_arn = p.create_dataset(name=dataset_name, schemaArn=schema_arn,
                                   datasetGroupArn=group_arn, datasetType="Interactions",
                                   tags=marker)["datasetArn"]
    ctx.on_cleanup(_delete_and_wait(
        ctx, lambda: p.delete_dataset(datasetArn=dataset_arn),
        lambda: p.describe_dataset(datasetArn=dataset_arn), "dataset"))
    assert re.fullmatch(arn_head + "dataset/" + re.escape(group_name) + "/INTERACTIONS",
                        dataset_arn), f"dataset ARN has an unexpected shape: {dataset_arn!r}"
    dataset = _poll(lambda: _status_or_gone(lambda: p.describe_dataset(datasetArn=dataset_arn),
                                            "dataset"),
                    lambda s: s == "ACTIVE", "dataset ACTIVE",
                    _wait_s(ctx, timeout_s=300))
    assert dataset == "ACTIVE", f"dataset ended in {dataset!r}, expected ACTIVE"

    # The positive control: the group's first tracker is accepted and becomes ACTIVE.
    first = p.create_event_tracker(name=first_name, datasetGroupArn=group_arn, tags=marker)
    first_arn = first["eventTrackerArn"]
    ctx.on_cleanup(_delete_and_wait(
        ctx, lambda: p.delete_event_tracker(eventTrackerArn=first_arn),
        lambda: p.describe_event_tracker(eventTrackerArn=first_arn), "eventTracker"))
    assert re.fullmatch(arn_head + r"event-tracker/[0-9a-f]+", first_arn), (
        f"event tracker ARN has an unexpected shape: {first_arn!r}")
    assert re.fullmatch(r"[0-9a-f-]{36}", first["trackingId"]), (
        f"tracking id has an unexpected shape: {first['trackingId']!r}")
    status = _poll(lambda: _status_or_gone(
        lambda: p.describe_event_tracker(eventTrackerArn=first_arn), "eventTracker"),
        lambda s: s == "ACTIVE", "first event tracker ACTIVE",
        _wait_s(ctx, timeout_s=600))
    assert status == "ACTIVE", f"first event tracker ended in {status!r}, expected ACTIVE"
    described = p.describe_event_tracker(eventTrackerArn=first_arn)["eventTracker"]
    echoed = {k: described.get(k) for k in ("name", "eventTrackerArn", "datasetGroupArn",
                                            "trackingId", "accountId")}
    assert echoed == {"name": first_name, "eventTrackerArn": first_arn,
                      "datasetGroupArn": group_arn, "trackingId": first["trackingId"],
                      "accountId": first_arn.split(":")[4]}, (
        f"DescribeEventTracker does not echo the created tracker: {echoed!r}")

    # The one break: a second tracker on the same group.
    refused = _refusal(lambda: p.create_event_tracker(name=second_name, datasetGroupArn=group_arn,
                                                      tags=marker))
    assert _masked(refused, first_arn) == ("ResourceAlreadyExistsException",
                                           "Another resource with Arn {arn} already exists."), (
        f"a second event tracker on one dataset group got {refused!r}")
    listed = _poll(lambda: _tracker_arns(p, group_arn), lambda arns: first_arn in arns,
                   "the first tracker listed", _wait_s(ctx, timeout_s=60))
    assert listed == {first_arn}, f"after the refusal the group lists trackers {listed!r}"

    # The restore: delete the first tracker and watch it go.
    deleted = p.delete_event_tracker(eventTrackerArn=first_arn)
    assert deleted["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"DeleteEventTracker answered {deleted['ResponseMetadata']['HTTPStatusCode']!r}")
    gone = _poll(lambda: _status_or_gone(
        lambda: p.describe_event_tracker(eventTrackerArn=first_arn), "eventTracker"),
        lambda s: s == _GONE, "the deleted tracker reading as not found",
        _wait_s(ctx, timeout_s=600))
    assert gone == _GONE, f"the deleted tracker reads as {gone!r}, expected {_GONE}"
    described_gone = _refusal(lambda: p.describe_event_tracker(eventTrackerArn=first_arn))
    assert _masked(described_gone, first_arn) == (_GONE, "Resource Arn {arn} does not exist."), (
        f"describing the deleted tracker gave {described_gone!r}")
    after = _poll(lambda: _tracker_arns(p, group_arn), lambda arns: first_arn not in arns,
                  "the deleted tracker leaving the list", _wait_s(ctx, timeout_s=60))
    assert after == set(), f"after the delete the group still lists trackers {after!r}"
    redelete = _refusal(lambda: p.delete_event_tracker(eventTrackerArn=first_arn))
    assert _masked(redelete, first_arn) == (
        _GONE, "The given event tracker does not exist: {arn}"), (
        f"deleting the tracker a second time gave {redelete!r}")
    kept = p.describe_dataset(datasetArn=dataset_arn)["dataset"]
    assert (kept["datasetArn"], kept["status"]) == (dataset_arn, "ACTIVE"), (
        f"the interactions dataset after the tracker delete is {kept['datasetArn']!r} "
        f"in {kept['status']!r}")

    # The identical create is now accepted.
    second = p.create_event_tracker(name=second_name, datasetGroupArn=group_arn, tags=marker)
    second_arn = second["eventTrackerArn"]
    ctx.on_cleanup(_delete_and_wait(
        ctx, lambda: p.delete_event_tracker(eventTrackerArn=second_arn),
        lambda: p.describe_event_tracker(eventTrackerArn=second_arn), "eventTracker"))
    assert re.fullmatch(arn_head + r"event-tracker/[0-9a-f]+", second_arn), (
        f"second event tracker ARN has an unexpected shape: {second_arn!r}")
    assert re.fullmatch(r"[0-9a-f-]{36}", second["trackingId"]), (
        f"second tracking id has an unexpected shape: {second['trackingId']!r}")
    status = _poll(lambda: _status_or_gone(
        lambda: p.describe_event_tracker(eventTrackerArn=second_arn), "eventTracker"),
        lambda s: s == "ACTIVE", "second event tracker ACTIVE",
        _wait_s(ctx, timeout_s=600))
    assert status == "ACTIVE", f"second event tracker ended in {status!r}, expected ACTIVE"
    now = p.describe_event_tracker(eventTrackerArn=second_arn)["eventTracker"]
    now_echo = {k: now.get(k) for k in ("name", "datasetGroupArn", "trackingId")}
    assert now_echo == {"name": second_name, "datasetGroupArn": group_arn,
                        "trackingId": second["trackingId"]}, (
        f"DescribeEventTracker does not echo the re-created tracker: {now_echo!r}")
    final = _poll(lambda: _tracker_arns(p, group_arn), lambda arns: second_arn in arns,
                  "the second tracker listed", _wait_s(ctx, timeout_s=60))
    assert final == {second_arn}, f"the group finally lists trackers {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
