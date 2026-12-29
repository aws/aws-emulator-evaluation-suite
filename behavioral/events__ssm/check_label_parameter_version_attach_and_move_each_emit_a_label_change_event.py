"""label-parameter-version-attach-and-move-each-emit-a-label-change-event."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "label-parameter-version-attach-and-move-each-emit-a-label-change-event"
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


def _labels(ssm, name: str) -> dict:
    """Version number to its labels, from the parameter's full history."""
    out: dict = {}
    for page in ssm.get_paginator("get_parameter_history").paginate(Name=name):
        for row in page["Parameters"]:
            out[row["Version"]] = sorted(row.get("Labels", []))
    return out


@tags("axis:happy-path", "cap:c1", "concern:eventing", "plane:control")
def run(ctx) -> None:
    """Attaching a label and moving it each put a LabelParameterVersion change event naming the
    label and the versions it left and reached; history and label reads agree with the events.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/reference-eventbridge-events.html
    """
    events, ssm, sqs = ctx.client("events"), ctx.client("ssm"), ctx.client("sqs")
    name = ctx.unique_name("sim2real-xsvc-plbl-")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    url, rule_arn = _wire(ctx, events, sqs, [name], tag)

    ssm.put_parameter(Name=name, Value="one", Type="String", Tags=tag)
    ctx.on_cleanup(_teardown(lambda n=name: ssm.delete_parameter(Name=n), "ParameterNotFound"))
    seen: dict = {}
    _warm(ctx, ssm, sqs, url, seen, name)
    newest = ssm.put_parameter(Name=name, Value="two", Type="String", Overwrite=True)["Version"]
    _await(ctx, sqs, url, seen, _op(name, "Update"), "Update")

    first = ssm.label_parameter_version(Name=name, ParameterVersion=1, Labels=["stable"])
    assert first.get("InvalidLabels") == [], f"attaching the label reported {first!r}"
    assert first["ParameterVersion"] == 1, f"label went to version {first['ParameterVersion']!r}"
    attached = _await(ctx, sqs, url, seen, _op(name, "LabelParameterVersion"), "first label")
    earlier = {e["id"] for e in attached}

    moved = ssm.label_parameter_version(Name=name, ParameterVersion=newest, Labels=["stable"])
    assert moved.get("InvalidLabels") == [], f"moving the label reported {moved!r}"
    assert moved["ParameterVersion"] == newest, f"label went to {moved['ParameterVersion']!r}"
    later = _await(ctx, sqs, url, seen,
                   lambda e: _op(name, "LabelParameterVersion")(e) and e["id"] not in earlier,
                   "label move")

    partition = rule_arn.split(":")[1]
    arn = f"arn:{partition}:ssm:{ctx.region}:{ctx.account}:parameter/{name}"
    def expect(events_seen, before: str, after: str) -> None:
        want = {"operation": "LabelParameterVersion", "name": name, "type": "String",
                "label": "stable", "fromVersion": before, "toVersion": after}
        for event in events_seen:
            assert event["source"] == "aws.ssm", f"source was {event['source']!r}"
            assert event["resources"] == [arn], f"resources were {event['resources']!r}"
            assert event["detail"] == want, f"detail was {event['detail']!r}, expected {want!r}"

    expect(attached, "", "1")
    expect(later, "1", str(newest))

    history = _labels(ssm, name)
    assert history.get(1) == [] and history.get(newest) == ["stable"], (
        f"labels by version were {history!r}; expected the label only on version {newest}"
    )
    got = ssm.get_parameter(Name=f"{name}:stable")["Parameter"]
    assert (got["Version"], got["Value"]) == (newest, "two"), f"the label resolved to {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
