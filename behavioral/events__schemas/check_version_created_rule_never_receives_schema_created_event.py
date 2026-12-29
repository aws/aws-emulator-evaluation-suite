"""version-created-rule-never-receives-schema-created-event."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "version-created-rule-never-receives-schema-created-event"
GROUP = "eventing"
SERVICES = ["events", "schemas"]


def _openapi(*fields: str) -> str:
    props = {f: {"type": "string"} for f in fields}
    return json.dumps({
        "openapi": "3.0.0",
        "info": {"title": "MeterRead", "version": "1.0.0"},
        "paths": {},
        "components": {"schemas": {"MeterRead": {"type": "object", "properties": props}}},
    })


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


def _take(sqs, url: str) -> list[dict]:
    """Receive once from ``url``, delete what came, and return the parsed events."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    out = []
    for msg in got.get("Messages", []):
        assert isinstance(msg.get("ReceiptHandle"), str) and msg["ReceiptHandle"], (
            f"ReceiveMessage returned a message without a ReceiptHandle: {sorted(msg)!r}"
        )
        out.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return out


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(10.0, min(want, left - 90.0))


def _routed_queue(ctx, events, sqs, label: str, detail_type: str, registry: str, probe: str):
    """A queue fed by its own default-bus rule for one schema detail-type of ``registry``."""
    queue = ctx.unique_name(f"sim2real-xsvc-svc-{label}-")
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
    rule = ctx.unique_name(f"sim2real-xsvc-svc-{label}-")
    pattern = {"$or": [
        {"source": ["aws.schemas"], "detail-type": [detail_type],
         "detail": {"RegistryName": [registry]}},
        {"source": [probe], "detail-type": [label]},
    ]}
    arn = events.put_rule(Name=rule, EventPattern=json.dumps(pattern), State="ENABLED",
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda r=rule: events.delete_rule(Name=r),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:events:{re.escape(ctx.region)}:{ctx.account}:rule/{re.escape(rule)}", arn
    ), f"PutRule RuleArn is not arn:<partition>:events:<region>:<account>:rule/<rule>: {arn!r}"
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": qarn,
            "Condition": {"ArnEquals": {"aws:SourceArn": arn}},
        }],
    })})
    put = events.put_targets(Rule=rule, Targets=[{"Id": "to-queue", "Arn": qarn}])
    ctx.on_cleanup(_teardown(lambda r=rule: events.remove_targets(Rule=r, Ids=["to-queue"]),
                             "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"PutTargets refused the {label} queue: {put!r}"
    return url


def _await_probe(ctx, events, sqs, url: str, probe: str, label: str) -> None:
    """Send probes on the rule's own custom branch until one arrives: the route is live."""
    stop = time.monotonic() + _cap(ctx, 120.0)
    for _ in range(10):
        put = events.put_events(Entries=[{"Source": probe, "DetailType": label, "Detail": "{}"}])
        assert put["FailedEntryCount"] == 0, f"PutEvents refused the {label} probe: {put!r}"
        until = min(stop, time.monotonic() + 12.0)
        while time.monotonic() < until:
            if any(e.get("source") == probe for e in _take(sqs, url)):
                return
        if time.monotonic() >= stop:
            break
    raise AssertionError(f"no probe reached the {label} queue through its rule")


def _schema_events(sqs, url: str) -> list[dict]:
    return [e for e in _take(sqs, url) if e.get("source") == "aws.schemas"]


@tags("axis:negative-delivery", "cap:c4", "concern:eventing", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A rule matching detail-type Schema Version Created receives only that detail-type, for a
    create and an update, never Schema Created, which a twin rule receives only at version 1.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/event-reference.html
    Reference: https://docs.aws.amazon.com/eventbridge/latest/ref/events-ref-schemas.html
    """
    events, sqs, sch = ctx.client("events"), ctx.client("sqs"), ctx.client("schemas")
    registry = ctx.unique_name("sim2real-xsvc-svc-reg-")
    base = ctx.unique_name("sim2real-xsvc-svc-sch-")
    probe = ctx.unique_name("sim2real.route-").lower()

    versions_q = _routed_queue(ctx, events, sqs, "versions", "Schema Version Created",
                               registry, probe)
    created_q = _routed_queue(ctx, events, sqs, "created", "Schema Created", registry, probe)
    _await_probe(ctx, events, sqs, versions_q, probe, "versions")
    _await_probe(ctx, events, sqs, created_q, probe, "created")

    sch.create_registry(RegistryName=registry, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda r=registry: sch.delete_registry(RegistryName=r),
                             "NotFoundException"))

    # Schema events are delivered best effort: a create or update whose events never arrive is
    # followed by another, and the claim is graded on what was delivered. A create is graded once
    # its Schema Created event reaches the twin rule and its version 1 event the version rule.
    made: dict[str, set[str]] = {}
    began: dict[str, float] = {}
    versions: list[dict] = []
    created: list[dict] = []
    schema = None
    latency = 0.0

    def _ids(evs: list[dict]) -> set[tuple]:
        return {(e["detail"].get("SchemaName"), e["detail"].get("Version")) for e in evs}

    for attempt in range(3):
        name = f"{base}-{attempt}"
        v1 = sch.create_schema(RegistryName=registry, SchemaName=name, Type="OpenApi3",
                               Content=_openapi("meterId"), Tags={"sim2real": CHECK})
        ctx.on_cleanup(_teardown(
            lambda r=registry, s=name: sch.delete_schema(RegistryName=r, SchemaName=s),
            "NotFoundException",
        ))
        assert v1["SchemaVersion"] == "1", f"CreateSchema made version {v1['SchemaVersion']!r}"
        made[name] = {"1"}
        began[name] = time.monotonic()
        stop = began[name] + _cap(ctx, 90.0)
        while schema is None and time.monotonic() < stop:
            created.extend(_schema_events(sqs, created_q))
            versions.extend(_schema_events(sqs, versions_q))
            done = _ids(created) & _ids(versions)
            for made_name in made:
                if (made_name, "1") in done:
                    schema, latency = made_name, time.monotonic() - began[made_name]
                    break
        if schema is not None or (ctx.time_left() or 900.0) < 200.0:
            break
    assert schema is not None, (
        f"no create of {len(made)} delivered both its Schema Created event to the twin rule and "
        f"its version 1 Schema Version Created event to the version rule; Schema Created for "
        f"{sorted(_ids(created))!r}, Schema Version Created for {sorted(_ids(versions))!r}"
    )

    fields = ["meterId"]
    updated = None
    for extra in ("kwh", "voltage", "phase"):
        fields.append(extra)
        up = sch.update_schema(RegistryName=registry, SchemaName=schema, Type="OpenApi3",
                               Content=_openapi(*fields))
        new = up["SchemaVersion"]
        assert isinstance(new, str) and re.fullmatch(r"[1-9][0-9]*", new), (
            f"UpdateSchema SchemaVersion is not a positive integer string: {new!r}"
        )
        assert new not in made[schema], (
            f"UpdateSchema returned version {new!r}, already one of {sorted(made[schema])!r}"
        )
        made[schema].add(new)
        stop = time.monotonic() + _cap(ctx, 90.0)
        while updated is None and time.monotonic() < stop:
            versions.extend(_schema_events(sqs, versions_q))
            created.extend(_schema_events(sqs, created_q))
            if any((e["detail"].get("SchemaName"), e["detail"].get("Version"))
                   == (schema, up["SchemaVersion"]) for e in versions):
                updated = up["SchemaVersion"]
        if updated is not None or (ctx.time_left() or 900.0) < 150.0:
            break
    assert updated is not None and updated != "1", (
        f"the Schema Version Created rule received no event for an update of the schema; "
        f"versions made {sorted(made[schema])!r}"
    )

    # Hold both queues for a window sized from the control's latency, so a Schema Created event
    # misrouted to the version rule, or one emitted for the update, is caught if it is late.
    window = max(10.0, 3.0 * latency)
    hold = time.monotonic() + min(window, _cap(ctx, window))
    while time.monotonic() < hold:
        versions.extend(_schema_events(sqs, versions_q))
        created.extend(_schema_events(sqs, created_q))

    wrong_type = [e for e in versions if e.get("detail-type") != "Schema Version Created"]
    assert wrong_type == [], (
        f"the Schema Version Created rule delivered other detail-types: "
        f"{sorted({e.get('detail-type') for e in wrong_type})!r}"
    )
    unknown = [e for e in versions
               if e["detail"].get("RegistryName") != registry
               or e["detail"].get("SchemaType") != "OpenApi3"
               or e["detail"].get("Version") not in made.get(e["detail"].get("SchemaName"), ())]
    assert unknown == [], f"version events not matching a version this check made: {unknown!r}"
    bad_created = [e for e in created
                   if e.get("detail-type") != "Schema Created"
                   or e["detail"].get("SchemaName") not in made
                   or e["detail"].get("Version") != "1"]
    assert bad_created == [], (
        f"the Schema Created rule received events other than version 1 of a created schema, "
        f"such as one for an update: {bad_created!r}"
    )

    listed = sch.get_paginator("list_schema_versions").paginate(
        RegistryName=registry, SchemaName=schema)
    have = {v["SchemaVersion"] for page in listed for v in page["SchemaVersions"]}
    assert have == made[schema], (
        f"ListSchemaVersions returned {sorted(have)!r}, expected {sorted(made[schema])!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
