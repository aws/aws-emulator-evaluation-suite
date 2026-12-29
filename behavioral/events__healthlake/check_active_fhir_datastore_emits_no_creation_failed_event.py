"""active-fhir-datastore-emits-no-creation-failed-event."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "active-fhir-datastore-emits-no-creation-failed-event"
GROUP = "eventing"
SERVICES = ["events", "healthlake"]

# Provisioning and deletion of the datastore take minutes.
_BUDGET_S = 1500
_OWNER_TAG = {"Key": "sim2real", "Value": CHECK}


def _gone_ok(undo, *missing_codes: str):
    """Wrap ``undo`` so that only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing_codes:
                raise

    return call


def _time_cap(ctx) -> float:
    left = ctx.time_left()
    return _BUDGET_S if left is None else max(5.0, min(_BUDGET_S, left - 60))


def _state_of(healthlake, ds_id: str) -> str:
    try:
        return healthlake.describe_fhir_datastore(DatastoreId=ds_id)["DatastoreProperties"]["DatastoreStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return "DELETED"


def _await_state(ctx, healthlake, ds_id: str, targets: tuple) -> str:
    """Read the datastore's status until it is in ``targets``; back off from 2 s between reads."""
    stop_at = time.monotonic() + _time_cap(ctx)
    gap = 2.0
    state = _state_of(healthlake, ds_id)
    while state not in targets:
        if time.monotonic() > stop_at:
            raise AssertionError(f"datastore read {state!r} when time ran out; wanted one of {targets!r}")
        time.sleep(gap)
        gap = min(gap * 1.5, 20.0)
        state = _state_of(healthlake, ds_id)
    return state


def _retire_datastore(ctx, healthlake, ds_id: str) -> None:
    if _state_of(healthlake, ds_id) not in ("DELETING", "DELETED"):
        try:
            healthlake.delete_fhir_datastore(DatastoreId=ds_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _await_state(ctx, healthlake, ds_id, ("DELETED",))


def _detach_and_delete(events, rule_name: str) -> None:
    events.remove_targets(Rule=rule_name, Ids=["q"])
    events.delete_rule(Name=rule_name)


def _wire_rule(ctx, events, sqs, queue_url: str, queue_arn: str, pattern: dict) -> None:
    """A rule on the default bus whose one target is ``queue_url``, allowed to send there."""
    name = ctx.unique_name("sim2real-xsvc-hl-neg-")
    arn = events.put_rule(Name=name, EventPattern=json.dumps(pattern), State="ENABLED", Tags=[_OWNER_TAG])["RuleArn"]
    ctx.on_cleanup(_gone_ok(lambda n=name: _detach_and_delete(events, n), "ResourceNotFoundException"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "events.amazonaws.com"},
                "Action": "sqs:SendMessage",
                "Resource": queue_arn,
                "Condition": {"ArnEquals": {"aws:SourceArn": arn}},
            }
        ],
    }
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps(grant)})
    answer = events.put_targets(Rule=name, Targets=[{"Id": "q", "Arn": queue_arn}])
    assert answer["FailedEntryCount"] == 0, f"PutTargets did not accept the queue: {answer['FailedEntries']!r}"


def _new_queue(ctx, sqs, prefix: str) -> tuple:
    url = sqs.create_queue(QueueName=ctx.unique_name(prefix), tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_gone_ok(lambda u=url: sqs.delete_queue(QueueUrl=u), "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _pull(sqs, url: str) -> list:
    """The events now waiting in ``url``, deleted as they are read."""
    found = []
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1).get("Messages", []):
        found.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return found


def _first_arrival(ctx, sqs, url: str, want: set) -> tuple:
    """``(seconds, detail-types seen)`` until every type in ``want`` has arrived at ``url``."""
    began = time.monotonic()
    stop_at = began + _time_cap(ctx)
    seen: set = set()
    while not want <= seen:
        if time.monotonic() > stop_at:
            raise AssertionError(f"control queue saw {sorted(seen)!r}, never all of {sorted(want)!r}")
        seen |= {e.get("detail-type") for e in _pull(sqs, url)}
        time.sleep(1)
    return time.monotonic() - began, seen


def _collect_over(sqs, url: str, latency_s: float) -> list:
    """Everything ``url`` receives over ``max(10 s, 3 x latency_s)``."""
    stop_at = time.monotonic() + max(10.0, 3.0 * latency_s)
    seen: list = []
    while True:
        seen.extend(_pull(sqs, url))
        if time.monotonic() >= stop_at:
            return seen
        time.sleep(1)


@tags("axis:negative-delivery", "cap:c4", "concern:eventing", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A datastore that reaches ACTIVE emits no Data Store Creation Failed event: a rule for that type
    on its name receives nothing, while a twin rule for Creating and Active on the same name receives both.

    Reference: https://docs.aws.amazon.com/healthlake/latest/devguide/monitoring-eventbridge.html
    """
    healthlake = ctx.client("healthlake")
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    ds_name = ctx.unique_name("sim2real-xsvc-hl-neg-ds-")
    ok_url, ok_arn = _new_queue(ctx, sqs, "sim2real-xsvc-hl-ok-")
    failed_url, failed_arn = _new_queue(ctx, sqs, "sim2real-xsvc-hl-failed-")
    base = {"source": ["aws.healthlake"], "detail": {"datastoreName": [ds_name]}}
    _wire_rule(ctx, events, sqs, ok_url, ok_arn, {**base, "detail-type": ["Data Store Creating", "Data Store Active"]})
    _wire_rule(ctx, events, sqs, failed_url, failed_arn, {**base, "detail-type": ["Data Store Creation Failed"]})

    ds_id = healthlake.create_fhir_datastore(DatastoreName=ds_name, DatastoreTypeVersion="R4", Tags=[_OWNER_TAG])[
        "DatastoreId"
    ]
    ctx.on_cleanup(lambda d=ds_id: _retire_datastore(ctx, healthlake, d))

    final = _await_state(ctx, healthlake, ds_id, ("ACTIVE", "CREATE_FAILED"))
    assert final == "ACTIVE", f"datastore settled in {final!r}, so the control premise does not hold"

    latency, seen = _first_arrival(ctx, sqs, ok_url, {"Data Store Creating", "Data Store Active"})
    assert seen == {"Data Store Creating", "Data Store Active"}, (
        f"the control rule for Creating and Active delivered detail-types {sorted(seen)!r}"
    )
    stray = _collect_over(sqs, failed_url, latency)
    assert stray == [], (
        f"{len(stray)} event(s) of type {sorted({e.get('detail-type') for e in stray})!r} reached the "
        f"Creation Failed rule for a datastore that became ACTIVE"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
