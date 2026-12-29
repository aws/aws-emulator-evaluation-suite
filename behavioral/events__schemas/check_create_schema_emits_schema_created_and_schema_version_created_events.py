"""create-schema-emits-schema-created-and-schema-version-created-events."""
from __future__ import annotations

import datetime as _dt
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-schema-emits-schema-created-and-schema-version-created-events"
GROUP = "eventing"
SERVICES = ["events", "schemas"]

_DOC = {
    "openapi": "3.0.0",
    "info": {"title": "ParcelShipped", "version": "1.0.0"},
    "paths": {},
    "components": {
        "schemas": {
            "ParcelShipped": {
                "type": "object",
                "properties": {"parcelId": {"type": "string"}, "carrier": {"type": "string"}},
            }
        }
    },
}


def _teardown(undo, *not_found: str):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drain(sqs, url: str) -> list[dict]:
    """One receive from ``url``; every message is deleted and returned as its parsed event."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    events = []
    for msg in got.get("Messages", []):
        assert isinstance(msg.get("ReceiptHandle"), str) and msg["ReceiptHandle"], (
            f"ReceiveMessage returned a message without a ReceiptHandle: {sorted(msg)!r}"
        )
        events.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return events


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return time.monotonic() + max(10.0, min(cap, left - 30.0))


@tags("axis:happy-path", "cap:c4", "concern:eventing", "plane:data", "dp:api")
def run(ctx) -> None:
    """Creating a schema puts one Schema Created and one Schema Version Created event, both
    version 1 and naming the schema and registry, on the default bus where a rule delivers them.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/event-reference.html
    Reference: https://docs.aws.amazon.com/eventbridge/latest/ref/events-ref-schemas.html
    """
    events, sqs, sch = ctx.client("events"), ctx.client("sqs"), ctx.client("schemas")
    queue = ctx.unique_name("sim2real-xsvc-schev-q-")
    rule = ctx.unique_name("sim2real-xsvc-schev-r-")
    registry = ctx.unique_name("sim2real-xsvc-schev-reg-")
    base = ctx.unique_name("sim2real-xsvc-schev-sch-")
    probe_source = ctx.unique_name("sim2real.probe-").lower()

    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(queue)}", url), (
        f"CreateQueue QueueUrl is not <endpoint>/<account>/<queue>: {url!r}"
    )
    qarn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    assert re.fullmatch(
        rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(queue)}", qarn
    ), f"QueueArn is not arn:<partition>:sqs:<region>:<account>:<queue>: {qarn!r}"

    pattern = {"$or": [
        {
            "source": ["aws.schemas"],
            "detail-type": ["Schema Created", "Schema Version Created"],
            "detail": {"RegistryName": [registry]},
        },
        {"source": [probe_source]},
    ]}
    rule_arn = events.put_rule(
        Name=rule, EventPattern=json.dumps(pattern), State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda r=rule: events.delete_rule(Name=r),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:events:{re.escape(ctx.region)}:{ctx.account}:rule/{re.escape(rule)}", rule_arn
    ), f"PutRule RuleArn is not arn:<partition>:events:<region>:<account>:rule/<rule>: {rule_arn!r}"

    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": qarn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})

    added = events.put_targets(Rule=rule, Targets=[{"Id": "schema-events", "Arn": qarn}])
    ctx.on_cleanup(_teardown(lambda r=rule: events.remove_targets(Rule=r, Ids=["schema-events"]),
                             "ResourceNotFoundException"))
    assert added["FailedEntryCount"] == 0, f"PutTargets refused the queue: {added!r}"

    # A new rule, target and queue policy take a moment to route; a probe on the rule's
    # own custom source proves the path is live before the schema event is produced.
    seen: list[dict] = []
    live = False
    stop = _deadline(ctx, 120.0)
    for _ in range(10):
        put = events.put_events(Entries=[{
            "Source": probe_source, "DetailType": "path probe", "Detail": json.dumps({"p": 1}),
        }])
        assert put["FailedEntryCount"] == 0, f"PutEvents refused the probe: {put!r}"
        until = min(stop, time.monotonic() + 12.0)
        while time.monotonic() < until and not live:
            got = _drain(sqs, url)
            seen.extend(got)
            live = any(e.get("source") == probe_source for e in got)
        if live or time.monotonic() >= stop:
            break
    assert live, f"no probe reached the queue through the rule; received {seen!r}"

    reg = sch.create_registry(RegistryName=registry, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda r=registry: sch.delete_registry(RegistryName=r),
                             "NotFoundException"))
    assert reg["RegistryName"] == registry, f"CreateRegistry echoed {reg['RegistryName']!r}"

    # Schema events are delivered best effort, so a create whose pair never arrives is followed by
    # another create; the claim is graded on a create whose events were delivered.
    wanted = {"Schema Created", "Schema Version Created"}
    partition = qarn.split(":")[1]
    made_arns: dict[str, str] = {}
    received: list[dict] = []
    schema = arn = None
    by_type: dict[str, dict] = {}
    pair_s = 0.0
    began: dict[str, float] = {}
    wall: dict[str, tuple[_dt.datetime, _dt.datetime]] = {}
    for attempt in range(4):
        name = f"{base}-{attempt}"
        began[name] = time.monotonic()
        before = _dt.datetime.now(_dt.timezone.utc)
        made = sch.create_schema(
            RegistryName=registry, SchemaName=name, Type="OpenApi3", Content=json.dumps(_DOC),
            Tags={"sim2real": CHECK},
        )
        wall[name] = (before, _dt.datetime.now(_dt.timezone.utc))
        ctx.on_cleanup(_teardown(
            lambda r=registry, s=name: sch.delete_schema(RegistryName=r, SchemaName=s),
            "NotFoundException",
        ))
        assert made["SchemaVersion"] == "1", f"CreateSchema made version {made['SchemaVersion']!r}"
        want_arn = f"arn:{partition}:schemas:{ctx.region}:{ctx.account}:schema/{registry}/{name}"
        assert made["SchemaArn"] == want_arn, (
            f"CreateSchema SchemaArn is not arn:<partition>:schemas:<region>:<account>:"
            f"schema/<registry>/<schema>; ends with schema name: "
            f"{made['SchemaArn'].endswith(f'schema/{registry}/{name}')!r}"
        )
        made_arns[name] = made["SchemaArn"]
        # A pair that completes late for an earlier create grades that create.
        stop = _deadline(ctx, 45.0)
        while time.monotonic() < stop and schema is None:
            received.extend(e for e in _drain(sqs, url) if e.get("source") == "aws.schemas")
            for made_name in made_arns:
                pair = {e.get("detail-type"): e for e in received
                        if e["detail"].get("SchemaName") == made_name}
                if set(pair) == wanted:
                    schema, arn, by_type = made_name, made_arns[made_name], pair
                    pair_s = time.monotonic() - began[made_name]
                    break
        if schema is not None or (ctx.time_left() or 900.0) < 140.0:
            break
    assert schema is not None, (
        f"none of {len(made_arns)} CreateSchema calls delivered both {sorted(wanted)!r}; "
        f"events {received!r}"
    )

    # Keep receiving for a window sized from how long the pair took, so a second distinct event
    # for a create has time to arrive; a redelivery of one event keeps its id and counts once.
    until = _deadline(ctx, min(60.0, max(20.0, 2.0 * pair_s)))
    while time.monotonic() < until:
        received.extend(e for e in _drain(sqs, url) if e.get("source") == "aws.schemas")
    for made_name in made_arns:
        for kind in sorted(wanted):
            ids = {e["id"] for e in received
                   if e["detail"].get("SchemaName") == made_name and e.get("detail-type") == kind}
            if made_name == schema:
                assert len(ids) == 1, f"the graded create put {len(ids)} distinct {kind} events"
            else:
                assert len(ids) <= 1, f"an earlier create put {len(ids)} distinct {kind} events"

    for kind, ev in sorted(by_type.items()):
        detail = ev["detail"]
        assert ev["source"] == "aws.schemas", f"{kind} source was {ev['source']!r}"
        assert ev["account"] == ctx.account, f"{kind} account did not match the caller's account"
        assert ev["region"] == ctx.region, f"{kind} region was {ev['region']!r}, not {ctx.region!r}"
        assert detail["SchemaName"] == schema, f"{kind} SchemaName was {detail['SchemaName']!r}"
        assert detail["RegistryName"] == registry, (
            f"{kind} RegistryName was {detail['RegistryName']!r}"
        )
        assert detail["SchemaType"] == "OpenApi3", f"{kind} SchemaType was {detail['SchemaType']!r}"
        assert detail["Version"] == "1", f"{kind} Version was {detail['Version']!r}, expected '1'"
        stamp = detail.get("CreationDate")
        assert isinstance(stamp, str), f"{kind} CreationDate is not a string: {stamp!r}"
        when = _dt.datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        assert when.tzinfo is not None, f"{kind} CreationDate carries no UTC offset: {stamp!r}"
        # Bracketed by clock reads around CreateSchema, with slack for clock skew.
        lo, hi = wall[schema]
        slack = _dt.timedelta(seconds=60)
        assert lo - slack <= when <= hi + slack, (
            f"{kind} CreationDate {stamp!r} is outside the CreateSchema call's window "
            f"{lo.isoformat()} to {hi.isoformat()}"
        )
        res = ev.get("resources")
        assert res == [arn], (
            f"{kind} resources held {len(res or [])} entr(ies), not exactly the created schema ARN; "
            f"ends match: {[r.endswith(f'schema/{registry}/{schema}') for r in res or []]!r}, "
            f"account in entry: {[ctx.account in r for r in res or []]!r}"
        )

    # Every delivered schema event is one of the two kinds, for a schema this check created,
    # at version 1, naming that schema's ARN.
    strays = [e for e in received
              if e.get("detail-type") not in wanted
              or e["detail"].get("SchemaName") not in made_arns
              or e["detail"].get("Version") != "1"
              or e.get("resources") != [made_arns[e["detail"]["SchemaName"]]]]
    assert strays == [], f"events not matching a create of this check arrived: {strays!r}"

    described = sch.describe_schema(RegistryName=registry, SchemaName=schema)
    assert described["SchemaVersion"] == "1", (
        f"DescribeSchema reports version {described['SchemaVersion']!r} after one create"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
