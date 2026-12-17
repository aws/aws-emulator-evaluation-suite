"""catalog-table-and-database-changes-publish-database-state-change-events."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "catalog-table-and-database-changes-publish-database-state-change-events"
GROUP = "event-propagation"
SERVICES = ["events", "glue", "sqs"]

_DETAIL_TYPE = "Glue Data Catalog Database State Change"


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


def _queue_for_rule(ctx, sqs, rule_arn: str) -> tuple[str, str]:
    """A queue whose policy admits EventBridge deliveries from ``rule_arn`` only."""
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-dbevt-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    return url, arn


def _drain(sqs, url: str) -> list[dict]:
    """Receive, delete and parse whatever is on the queue now."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    events = []
    for msg in got.get("Messages", []):
        events.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return events


def _collect_until(ctx, sqs, url: str, seen: list[dict], wanted, budget_s: float) -> None:
    """Append arrivals to ``seen`` until ``wanted(seen)`` holds; raise naming what arrived."""
    deadline = time.monotonic() + min(budget_s, max(ctx.time_left() - 60, 10))
    while not wanted(seen):
        if time.monotonic() > deadline:
            changes = [(e["detail"].get("typeOfChange"), e["detail"].get("changedTables")) for e in seen]
            raise AssertionError(f"expected catalog events never all arrived; got {changes!r}")
        seen.extend(_drain(sqs, url))


def _of(seen: list[dict], change: str, table: str | None = None) -> list[dict]:
    return [
        e for e in seen
        if e["detail"].get("typeOfChange") == change
        and (table is None or table in e["detail"].get("changedTables", []))
    ]


@tags("axis:happy-path", "cap:c2", "concern:eventing", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """CreateTable, DeleteTable and DeleteDatabase each publish a Glue Data Catalog Database State
    Change event naming the operation, the database and the affected table to an EventBridge rule.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/automating-awsglue-with-cloudwatch-events.html
    """
    glue = ctx.client("glue")
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    database = ctx.unique_name("sim2real-xsvc-db-")
    glue.create_database(DatabaseInput={"Name": database}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException")
    )

    rule = ctx.unique_name("sim2real-xsvc-dbrule-")
    pattern = {"source": ["aws.glue"], "detail-type": [_DETAIL_TYPE], "detail": {"databaseName": [database]}}
    rule_arn = events.put_rule(
        Name=rule, EventPattern=json.dumps(pattern), State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    url, queue_arn = _queue_for_rule(ctx, sqs, rule_arn)
    events.put_targets(Rule=rule, Targets=[{"Id": "queue", "Arn": queue_arn}])
    ctx.on_cleanup(
        _teardown(lambda: events.remove_targets(Rule=rule, Ids=["queue"]), "ResourceNotFoundException")
    )

    seen: list[dict] = []
    # A new rule starts matching shortly after PutRule returns: create warm-up tables until one
    # is delivered, so the graded changes below happen once the rule is live.
    for attempt in range(6):
        warm = f"warm_{attempt}"
        glue.create_table(DatabaseName=database, TableInput={"Name": warm, "TableType": "EXTERNAL_TABLE"})
        until = time.monotonic() + 25
        while not _of(seen, "CreateTable") and time.monotonic() < until:
            seen.extend(_drain(sqs, url))
        if _of(seen, "CreateTable"):
            break
    assert _of(seen, "CreateTable"), "no warm-up CreateTable event reached the rule's queue"

    table = "orders"
    glue.create_table(
        DatabaseName=database,
        TableInput={
            "Name": table,
            "TableType": "EXTERNAL_TABLE",
            "StorageDescriptor": {"Columns": [{"Name": "id", "Type": "string"}]},
        },
    )
    _collect_until(ctx, sqs, url, seen, lambda s: bool(_of(s, "CreateTable", table)), 120)
    glue.delete_table(DatabaseName=database, Name=table)
    _collect_until(ctx, sqs, url, seen, lambda s: bool(_of(s, "DeleteTable", table)), 120)
    glue.delete_database(Name=database)
    _collect_until(ctx, sqs, url, seen, lambda s: bool(_of(s, "DeleteDatabase")), 120)

    created = _of(seen, "CreateTable", table)[0]
    deleted = _of(seen, "DeleteTable", table)[0]
    dropped = _of(seen, "DeleteDatabase")[0]
    for name, event in (("CreateTable", created), ("DeleteTable", deleted), ("DeleteDatabase", dropped)):
        assert event["source"] == "aws.glue", f"{name} event source was {event['source']!r}"
        assert event["detail-type"] == _DETAIL_TYPE, f"{name} event detail-type was {event['detail-type']!r}"
        assert event["account"] == ctx.account, f"{name} event names another account (shape {len(event['account'])} chars)"
        assert event["region"] == ctx.region, f"{name} event region was {event['region']!r}, expected {ctx.region!r}"
        assert event["detail"]["databaseName"] == database, (
            f"{name} event databaseName was {event['detail']['databaseName']!r}, expected the check's database"
        )
    assert created["detail"]["changedTables"] == [table], (
        f"CreateTable event changedTables was {created['detail']['changedTables']!r}, expected [{table!r}]"
    )
    assert deleted["detail"]["changedTables"] == [table], (
        f"DeleteTable event changedTables was {deleted['detail']['changedTables']!r}, expected [{table!r}]"
    )
    assert dropped["detail"]["changedTables"] == [], (
        f"DeleteDatabase event changedTables was {dropped['detail']['changedTables']!r}, expected []"
    )
    partition = rule_arn.split(":")[1]
    prefix = f"arn:{partition}:glue:{ctx.region}:{ctx.account}"
    table_arn = f"{prefix}:table/{database}/{table}"
    for name, event in (("CreateTable", created), ("DeleteTable", deleted)):
        assert event["resources"] == [table_arn], (
            f"{name} event resources were {len(event['resources'])} ARN(s), expected the one table ARN"
        )
        assert event["detail"]["catalogId"] == ctx.account, f"{name} event catalogId is not the account"
    assert dropped["resources"] == [f"{prefix}:database/{database}"], (
        f"DeleteDatabase event resources were {len(dropped['resources'])} ARN(s), expected the database ARN"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
