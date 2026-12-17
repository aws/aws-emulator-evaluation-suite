"""partition-changes-publish-table-state-change-events-with-partition-values."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "partition-changes-publish-table-state-change-events-with-partition-values"
GROUP = "event-propagation"
SERVICES = ["events", "glue", "sqs"]

_TABLE_CHANGE = "Glue Data Catalog Table State Change"
_DATABASE_CHANGE = "Glue Data Catalog Database State Change"


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _receive_all(sqs, url: str) -> list[dict]:
    """Every event body on the queue right now, deleted once read."""
    batch = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    bodies = []
    for message in batch.get("Messages", []):
        bodies.append(json.loads(message["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=message["ReceiptHandle"])
    return bodies


def _await(ctx, sqs, url: str, log: list[dict], match, budget_s: float) -> dict:
    """The first logged event satisfying ``match``, receiving more until the budget is spent."""
    deadline = time.monotonic() + min(budget_s, max(ctx.time_left() - 60, 10))
    while True:
        hits = [e for e in log if match(e)]
        if hits:
            return hits[0]
        if time.monotonic() > deadline:
            summary = [(e["detail-type"], e["detail"].get("typeOfChange")) for e in log]
            raise AssertionError(f"no matching catalog event within {budget_s}s; received {summary!r}")
        log.extend(_receive_all(sqs, url))


def _partition(year: str, month: str) -> dict:
    return {"Values": [year, month], "StorageDescriptor": {"Columns": [{"Name": "amount", "Type": "bigint"}]}}


@tags("axis:happy-path", "cap:c2", "concern:eventing", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchCreatePartition, DeletePartition and UpdateTable publish Glue Data Catalog Table State
    Change events naming the table and, for partition changes, each changed partition's values
    as a bracketed list.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/automating-awsglue-with-cloudwatch-events.html
    """
    glue = ctx.client("glue")
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    database = ctx.unique_name("sim2real-xsvc-pdb-")
    glue.create_database(DatabaseInput={"Name": database}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))

    rule = ctx.unique_name("sim2real-xsvc-prule-")
    pattern = {
        "source": ["aws.glue"],
        "detail-type": [_TABLE_CHANGE, _DATABASE_CHANGE],
        "detail": {"databaseName": [database]},
    }
    rule_arn = events.put_rule(
        Name=rule, EventPattern=json.dumps(pattern), State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-pq-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    events.put_targets(Rule=rule, Targets=[{"Id": "catalog-queue", "Arn": queue_arn}])
    ctx.on_cleanup(
        _teardown(lambda: events.remove_targets(Rule=rule, Ids=["catalog-queue"]), "ResourceNotFoundException")
    )

    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-pbkt-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    log: list[dict] = []
    table = "sales"
    table_input = {
        "Name": table,
        "TableType": "EXTERNAL_TABLE",
        "PartitionKeys": [{"Name": "year", "Type": "string"}, {"Name": "month", "Type": "string"}],
        "StorageDescriptor": {
            "Columns": [{"Name": "amount", "Type": "bigint"}],
            "Location": f"s3://{bucket}/{table}/",
        },
    }
    # The rule matches only once it is live; recreate the table until its CreateTable event
    # arrives so the partition changes below are made after that point.
    def live() -> bool:
        return any(e["detail"].get("typeOfChange") == "CreateTable" for e in log)

    for _ in range(6):
        glue.create_table(DatabaseName=database, TableInput=table_input)
        until = time.monotonic() + 25
        while not live() and time.monotonic() < until:
            log.extend(_receive_all(sqs, url))
        if live():
            break
        glue.delete_table(DatabaseName=database, Name=table)
    assert live(), "no CreateTable event for the table reached the rule's queue"

    batch = glue.batch_create_partition(
        DatabaseName=database, TableName=table,
        PartitionInputList=[_partition("2024", "01"), _partition("2024", "02")],
    )
    assert batch.get("Errors", []) == [], f"BatchCreatePartition reported errors: {batch['Errors']!r}"
    created = _await(
        ctx, sqs, url, log, lambda e: e["detail"].get("typeOfChange") == "BatchCreatePartition", 120
    )

    glue.delete_partition(DatabaseName=database, TableName=table, PartitionValues=["2024", "01"])
    removed = _await(ctx, sqs, url, log, lambda e: e["detail"].get("typeOfChange") == "DeletePartition", 120)

    updated_input = dict(table_input, Parameters={"stage": "curated"})
    glue.update_table(DatabaseName=database, TableInput=updated_input)
    changed = _await(ctx, sqs, url, log, lambda e: e["detail"].get("typeOfChange") == "UpdateTable", 120)

    for name, event in (("BatchCreatePartition", created), ("DeletePartition", removed), ("UpdateTable", changed)):
        assert event["detail-type"] == _TABLE_CHANGE, f"{name} event detail-type was {event['detail-type']!r}"
        assert event["source"] == "aws.glue", f"{name} event source was {event['source']!r}"
        assert event["detail"]["databaseName"] == database, (
            f"{name} event databaseName was {event['detail']['databaseName']!r}, expected the check's database"
        )
        assert event["detail"]["tableName"] == table, (
            f"{name} event tableName was {event['detail']['tableName']!r}, expected {table!r}"
        )
    assert sorted(created["detail"]["changedPartitions"]) == ["[2024, 01]", "[2024, 02]"], (
        f"BatchCreatePartition changedPartitions was {created['detail']['changedPartitions']!r}, "
        "expected each partition's values as a bracketed, comma-space-separated list"
    )
    assert removed["detail"]["changedPartitions"] == ["[2024, 01]"], (
        f"DeletePartition changedPartitions was {removed['detail']['changedPartitions']!r}, expected ['[2024, 01]']"
    )
    remaining = [
        p["Values"]
        for page in glue.get_paginator("get_partitions").paginate(DatabaseName=database, TableName=table)
        for p in page["Partitions"]
    ]
    assert remaining == [["2024", "02"]], f"catalog partitions after the delete were {remaining!r}"
    assert changed["detail"]["changedPartitions"] == [], (
        f"UpdateTable changedPartitions was {changed['detail']['changedPartitions']!r}, expected []"
    )
    table_arn = f"arn:{rule_arn.split(':')[1]}:glue:{ctx.region}:{ctx.account}:table/{database}/{table}"
    for name, event in (("BatchCreatePartition", created), ("DeletePartition", removed), ("UpdateTable", changed)):
        assert event["resources"] == [table_arn], (
            f"{name} event resources were {len(event['resources'])} ARN(s), expected the one table ARN"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
