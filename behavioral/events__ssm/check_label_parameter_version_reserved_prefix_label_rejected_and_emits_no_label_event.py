"""label-parameter-version-reserved-prefix-label-rejected-and-emits-no-label-event."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "label-parameter-version-reserved-prefix-label-rejected-and-emits-no-label-event"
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


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A label starting with the reserved prefix aws comes back in InvalidLabels, is not attached
    and emits no label event, while a valid label on a twin parameter is announced at once.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/sysman-paramstore-labels.html
    """
    events, ssm, sqs = ctx.client("events"), ctx.client("ssm"), ctx.client("sqs")
    subject = ctx.unique_name("sim2real-xsvc-pinv-")
    twin = ctx.unique_name("sim2real-xsvc-pinv-")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    url, _ = _wire(ctx, events, sqs, [subject, twin], tag)

    for name in (subject, twin):
        ssm.put_parameter(Name=name, Value="labelled", Type="String", Tags=tag)
        ctx.on_cleanup(_teardown(lambda n=name: ssm.delete_parameter(Name=n), "ParameterNotFound"))
    seen: dict = {}
    _warm(ctx, ssm, sqs, url, seen, subject)
    _warm(ctx, ssm, sqs, url, seen, twin)
    labelled = _op(subject, "LabelParameterVersion")
    version = max(_labels(ssm, subject))

    reserved = "awsrelease"
    refused = ssm.label_parameter_version(Name=subject, ParameterVersion=version,
                                        Labels=[reserved])
    assert refused.get("InvalidLabels") == [reserved], f"the reserved label reported {refused!r}"

    started = time.monotonic()
    control = ssm.label_parameter_version(Name=twin, ParameterVersion=1, Labels=["release"])
    assert control.get("InvalidLabels") == [], f"the valid label reported {control!r}"
    _await(ctx, sqs, url, seen, _op(twin, "LabelParameterVersion"), "twin label")
    latency = time.monotonic() - started

    # The twin's label, sent after the refused one, is the barrier for the refused label's event.
    stray = _collect(ctx, sqs, url, seen, labelled, max(10.0, 3 * latency))
    assert stray == [], f"the refused label produced events: {[e['detail'] for e in stray]!r}"
    history = _labels(ssm, subject)
    assert all(v == [] for v in history.values()) and history, (
        f"labels by version after the refusal were {history!r}"
    )

    fixed = ssm.label_parameter_version(Name=subject, ParameterVersion=version,
                                      Labels=["release"])
    assert fixed.get("InvalidLabels") == [], f"the valid label on the subject reported {fixed!r}"
    hits = _await(ctx, sqs, url, seen, labelled, "subject label")
    for event in hits:
        assert event["detail"]["label"] == "release", f"detail was {event['detail']!r}"
    after = {v: labels for v, labels in _labels(ssm, subject).items() if labels}
    assert after == {version: ["release"]}, (
        f"labelled versions after the valid label were {after!r}, expected only {version}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
