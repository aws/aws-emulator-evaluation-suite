"""delete-parameters-batch-emits-delete-events-only-for-the-names-it-deleted."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-parameters-batch-emits-delete-events-only-for-the-names-it-deleted"
GROUP = "ssm-events"
SERVICES = ["events", "ssm"]

_CHANGE = "Parameter Store Change"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drain(sqs, url: str, seen: dict) -> None:
    """Move every message now on the queue into ``seen``, keyed by event id."""
    while True:
        msgs = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1
        ).get("Messages", [])
        if not msgs:
            return
        for m in msgs:
            event = json.loads(m["Body"])
            seen[event["id"]] = event
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])


def _collect(ctx, sqs, url: str, seen: dict, want, budget_s: float) -> list:
    """Poll the queue for up to ``budget_s`` until events matching ``want`` arrived."""
    left = ctx.time_left()
    left = 600.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(budget_s, left - 60.0))
    while True:
        _drain(sqs, url, seen)
        hits = [e for e in seen.values() if want(e)]
        if hits or time.monotonic() > deadline:
            return hits
        time.sleep(1)


def _await(ctx, sqs, url: str, seen: dict, want, what: str) -> list:
    """The events matching ``want``; raise naming ``what`` when none arrives."""
    hits = _collect(ctx, sqs, url, seen, want, 150.0)
    if not hits:
        got = sorted((e.get("detail", {}).get("name"), e.get("detail", {}).get("operation"))
                     for e in seen.values())
        raise AssertionError(f"no {what} event arrived; the queue held {got!r}")
    return hits


def _op(name: str, operation: str):
    """A matcher for the change event of ``operation`` on parameter ``name``."""
    return lambda e: (
        e.get("detail-type") == _CHANGE
        and e.get("detail", {}).get("name") == name
        and e.get("detail", {}).get("operation") == operation
    )


def _named(name: str):
    """A matcher for any change event on parameter ``name``."""
    return lambda e: e.get("detail-type") == _CHANGE and e.get("detail", {}).get("name") == name


def _wire(ctx, events, sqs, names: list, tag: list) -> tuple[str, str]:
    """A queue receiving every Parameter Store Change event for ``names``: (queue url, rule ARN)."""
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-pq-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    rule = ctx.unique_name("sim2real-xsvc-pr-")
    pattern = {"source": ["aws.ssm"], "detail-type": [_CHANGE], "detail": {"name": names}}
    rule_arn = events.put_rule(Name=rule, EventPattern=json.dumps(pattern), Tags=tag)["RuleArn"]
    ctx.on_cleanup(_teardown(lambda r=rule: events.delete_rule(Name=r), "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    put = events.put_targets(Rule=rule, Targets=[{"Id": "queue", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda r=rule: events.remove_targets(Rule=r, Ids=["queue"]),
                             "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"the queue target was refused: {put['FailedEntries']!r}"
    return url, rule_arn


def _warm(ctx, ssm, sqs, url: str, seen: dict, name: str) -> None:
    """Rewrite parameter ``name`` until one of its change events reaches the queue.

    A new rule and target can miss the first events while they take effect.
    """
    for attempt in range(5):
        if _collect(ctx, sqs, url, seen, _named(name), 30.0):
            return
        ssm.put_parameter(Name=name, Value=f"rewrite-{attempt}", Type="String", Overwrite=True)
    _await(ctx, sqs, url, seen, _named(name), "Create or Update")


def _assert_delete(ctx, events: list, name: str, rule_arn: str) -> None:
    """Assert each of ``events`` is the full Delete change event of String parameter ``name``."""
    partition = rule_arn.split(":")[1]
    arn = f"arn:{partition}:ssm:{ctx.region}:{ctx.account}:parameter/{name}"
    for event in events:
        assert event["source"] == "aws.ssm", f"source was {event['source']!r}"
        assert event["resources"] == [arn], f"resources were {event['resources']!r}"
        assert event["account"] == ctx.account, f"account had {len(event['account'])} characters"
        assert event["region"] == ctx.region, f"region was {event['region']!r}"
        want = {"operation": "Delete", "name": name, "type": "String"}
        assert event["detail"] == want, f"detail was {event['detail']!r}, expected {want!r}"


@tags("axis:negative-delivery", "cap:c1", "concern:eventing", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """DeleteParameters reports a never-created name as invalid and emits a Delete event only for
    the parameter it deleted; once that name exists, the same batch delete announces it too.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/sysman-paramstore-cwe.html
    """
    events, ssm, sqs = ctx.client("events"), ctx.client("ssm"), ctx.client("sqs")
    present = ctx.unique_name("sim2real-xsvc-pbat-")
    absent = ctx.unique_name("sim2real-xsvc-pbat-")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    url, rule_arn = _wire(ctx, events, sqs, [present, absent], tag)

    ctx.on_cleanup(_teardown(lambda n=absent: ssm.delete_parameter(Name=n), "ParameterNotFound"))
    ssm.put_parameter(Name=present, Value="kept-until-batch", Type="String", Tags=tag)
    ctx.on_cleanup(_teardown(lambda n=present: ssm.delete_parameter(Name=n), "ParameterNotFound"))
    seen: dict = {}
    _warm(ctx, ssm, sqs, url, seen, present)

    started = time.monotonic()
    out = ssm.delete_parameters(Names=[present, absent])
    assert out.get("DeletedParameters") == [present], f"deleted {out.get('DeletedParameters')!r}"
    assert out.get("InvalidParameters") == [absent], f"invalid {out.get('InvalidParameters')!r}"
    first = _await(ctx, sqs, url, seen, _op(present, "Delete"), "Delete of the existing parameter")
    latency = time.monotonic() - started

    # The batch's announced delete is the barrier; the refused name's event would ride with it.
    _assert_delete(ctx, first, present, rule_arn)
    stray = _collect(ctx, sqs, url, seen, _named(absent), max(10.0, 3 * latency))
    assert stray == [], f"the never-created name produced events: {[e['detail'] for e in stray]!r}"
    read = ssm.get_parameters(Names=[present, absent])
    assert sorted(read["InvalidParameters"]) == sorted([present, absent]), (
        f"after the batch GetParameters reported invalid {read['InvalidParameters']!r}"
    )

    ssm.put_parameter(Name=absent, Value="now-real", Type="String", Tags=tag)
    _await(ctx, sqs, url, seen, _op(absent, "Create"), "Create of the second name")
    again = ssm.delete_parameters(Names=[absent])
    assert again.get("DeletedParameters") == [absent], f"second batch {again!r}"
    assert not again.get("InvalidParameters"), f"second batch invalid {again!r}"
    hits = _await(ctx, sqs, url, seen, _op(absent, "Delete"), "Delete of the second name")
    _assert_delete(ctx, hits, absent, rule_arn)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
