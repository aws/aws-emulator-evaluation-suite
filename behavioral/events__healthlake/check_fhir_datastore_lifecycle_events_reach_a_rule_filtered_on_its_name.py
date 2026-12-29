"""fhir-datastore-lifecycle-events-reach-a-rule-filtered-on-its-name."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fhir-datastore-lifecycle-events-reach-a-rule-filtered-on-its-name"
GROUP = "eventing"
SERVICES = ["events", "healthlake"]

# Provisioning, deletion and event delivery together take minutes.
_BUDGET_S = 1500
_TAG_KV = {"Key": "sim2real", "Value": CHECK}
_CREATE_TYPES = {"Data Store Creating", "Data Store Active"}
_DELETE_TYPES = {"Data Store Deleting", "Data Store Deleted"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx) -> float:
    left = ctx.time_left()
    cap = _BUDGET_S if left is None else max(5.0, min(_BUDGET_S, left - 60))
    return time.monotonic() + cap


def _datastore_status(healthlake, datastore_id: str) -> str:
    try:
        props = healthlake.describe_fhir_datastore(DatastoreId=datastore_id)["DatastoreProperties"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "DELETED"
        raise
    return props["DatastoreStatus"]


def _delete_datastore(ctx, healthlake, datastore_id: str) -> None:
    """Delete the datastore unless it is already going, then wait until it reads DELETED."""
    if _datastore_status(healthlake, datastore_id) not in ("DELETING", "DELETED"):
        try:
            healthlake.delete_fhir_datastore(DatastoreId=datastore_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _wait_status(ctx, healthlake, datastore_id, {"DELETED"})


def _wait_status(ctx, healthlake, datastore_id: str, done: set) -> str:
    """Poll the datastore's status, backing off from 2 s, until it is one of ``done``."""
    end = _deadline(ctx)
    pause = 2.0
    status = _datastore_status(healthlake, datastore_id)
    while status not in done:
        if time.monotonic() > end:
            raise AssertionError(f"datastore still {status!r} at the deadline, waiting for {sorted(done)!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)
        status = _datastore_status(healthlake, datastore_id)
    return status


def _remove_rule(events, rule: str) -> None:
    events.remove_targets(Rule=rule, Ids=["inbox"])
    events.delete_rule(Name=rule)


def _drain(sqs, queue_url: str, by_type: dict) -> None:
    """Move every message now in the queue into ``by_type`` (detail-type -> list of events)."""
    while True:
        got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=1).get(
            "Messages", []
        )
        if not got:
            return
        for msg in got:
            event = json.loads(msg["Body"])
            by_type.setdefault(event.get("detail-type"), []).append(event)
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])


def _collect_until(ctx, sqs, queue_url: str, by_type: dict, wanted: set, what: str) -> None:
    end = _deadline(ctx)
    _drain(sqs, queue_url, by_type)
    while not wanted <= set(by_type):
        if time.monotonic() > end:
            raise AssertionError(f"{what}: received detail-types {sorted(by_type)!r}, still missing "
                                 f"{sorted(wanted - set(by_type))!r}")
        time.sleep(2)
        _drain(sqs, queue_url, by_type)


@tags("axis:happy-path", "cap:c4", "concern:eventing", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A FHIR datastore's create and delete emit Creating, Active, Deleting and Deleted events on the
    default bus, matched by the datastore's name before its id exists, each naming its id, ARN and endpoint.

    Reference: https://docs.aws.amazon.com/healthlake/latest/devguide/monitoring-eventbridge.html
    """
    healthlake = ctx.client("healthlake")
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-hl-events-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda u=queue_url: sqs.delete_queue(QueueUrl=u), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    datastore_name = ctx.unique_name("sim2real-xsvc-hl-ds-")
    rule = ctx.unique_name("sim2real-xsvc-hl-rule-")
    pattern = {"source": ["aws.healthlake"], "detail": {"datastoreName": [datastore_name]}}
    rule_arn = events.put_rule(Name=rule, EventPattern=json.dumps(pattern), State="ENABLED", Tags=[_TAG_KV])[
        "RuleArn"
    ]
    ctx.on_cleanup(_teardown(lambda r=rule: _remove_rule(events, r), "ResourceNotFoundException"))

    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "events.amazonaws.com"},
                "Action": "sqs:SendMessage",
                "Resource": queue_arn,
                "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
            }
        ],
    }
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps(policy)})
    added = events.put_targets(Rule=rule, Targets=[{"Id": "inbox", "Arn": queue_arn}])
    assert added["FailedEntryCount"] == 0, f"PutTargets refused the queue target: {added['FailedEntries']!r}"

    datastore_id = healthlake.create_fhir_datastore(
        DatastoreName=datastore_name, DatastoreTypeVersion="R4", Tags=[_TAG_KV]
    )["DatastoreId"]
    ctx.on_cleanup(lambda d=datastore_id: _delete_datastore(ctx, healthlake, d))
    assert re.fullmatch(r"[0-9a-f]{32}", datastore_id), (
        f"CreateFHIRDatastore returned a DatastoreId of length {len(datastore_id)}, not 32 lowercase hex digits"
    )

    _wait_status(ctx, healthlake, datastore_id, {"ACTIVE", "CREATE_FAILED"})
    props = healthlake.describe_fhir_datastore(DatastoreId=datastore_id)["DatastoreProperties"]
    assert props["DatastoreStatus"] == "ACTIVE", f"datastore settled in {props['DatastoreStatus']!r}, not 'ACTIVE'"

    by_type: dict = {}
    _collect_until(ctx, sqs, queue_url, by_type, _CREATE_TYPES, "create events")

    healthlake.delete_fhir_datastore(DatastoreId=datastore_id)
    _wait_status(ctx, healthlake, datastore_id, {"DELETED"})
    _collect_until(ctx, sqs, queue_url, by_type, _DELETE_TYPES, "delete events")

    unexpected = set(by_type) - _CREATE_TYPES - _DELETE_TYPES
    assert not unexpected, f"the rule matched detail-types {sorted(unexpected)!r} beside the lifecycle ones"
    for detail_type, received in sorted(by_type.items()):
        for event in received:
            assert event["source"] == "aws.healthlake", f"{detail_type} came from source {event['source']!r}"
            assert event["account"] == ctx.account and event["region"] == ctx.region, (
                f"{detail_type} names an account of {len(event['account'])} characters and Region "
                f"{event['region']!r}, expected this account and {ctx.region!r}"
            )
            assert event["resources"] == [props["DatastoreArn"]], (
                f"{detail_type} lists {len(event['resources'])} resource(s) that are not exactly the datastore ARN"
            )
            detail = event["detail"]
            assert detail["datastoreId"] == datastore_id, f"{detail_type} names a different datastoreId"
            assert detail["datastoreName"] == datastore_name, (
                f"{detail_type} names datastore {detail['datastoreName']!r}, expected {datastore_name!r}"
            )
            assert detail["datastoreTypeVersion"] == "R4", (
                f"{detail_type} carries datastoreTypeVersion {detail['datastoreTypeVersion']!r}, expected 'R4'"
            )
            assert detail["datastoreEndpoint"] == props["DatastoreEndpoint"], (
                f"{detail_type} carries an endpoint that differs from the one DescribeFHIRDatastore returned"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
