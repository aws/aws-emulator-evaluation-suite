"""delete-parameter-never-created-rejected-and-emits-no-delete-event."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-parameter-never-created-rejected-and-emits-no-delete-event"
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


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteParameter on a name never created is refused with ParameterNotFound and announces
    nothing, while a real delete on the same rule is announced; once created, it is announced.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_DeleteParameter.html
    """
    events, ssm, sqs = ctx.client("events"), ctx.client("ssm"), ctx.client("sqs")
    control = ctx.unique_name("sim2real-xsvc-pnf-")
    missing = ctx.unique_name("sim2real-xsvc-pnf-")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    url, rule_arn = _wire(ctx, events, sqs, [control, missing], tag)

    ctx.on_cleanup(_teardown(lambda n=missing: ssm.delete_parameter(Name=n), "ParameterNotFound"))
    ssm.put_parameter(Name=control, Value="control", Type="String", Tags=tag)
    ctx.on_cleanup(_teardown(lambda n=control: ssm.delete_parameter(Name=n), "ParameterNotFound"))
    seen: dict = {}
    _warm(ctx, ssm, sqs, url, seen, control)

    try:
        unexpected = ssm.delete_parameter(Name=missing)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"deleting a never-created parameter succeeded: {unexpected!r}")
    assert got == ("ParameterNotFound", ""), f"deleting a never-created parameter gave {got!r}"

    started = time.monotonic()
    ssm.delete_parameter(Name=control)
    done = _await(ctx, sqs, url, seen, _op(control, "Delete"), "Delete of the control parameter")
    latency = time.monotonic() - started

    _assert_delete(ctx, done, control, rule_arn)

    # The control's delete, sent after the refusal, is the barrier for the refused one.
    stray = _collect(ctx, sqs, url, seen, _named(missing), max(10.0, 3 * latency))
    assert stray == [], f"the refused delete produced events: {[e['detail'] for e in stray]!r}"

    ssm.put_parameter(Name=missing, Value="exists-now", Type="String", Tags=tag)
    _await(ctx, sqs, url, seen, _op(missing, "Create"), "Create of the once-missing name")
    ssm.delete_parameter(Name=missing)
    hits = _await(ctx, sqs, url, seen, _op(missing, "Delete"), "Delete of the once-missing name")
    _assert_delete(ctx, hits, missing, rule_arn)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
