"""put-targets-input-over-8192-chars-rejected-while-8192-is-delivered-verbatim."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-targets-input-over-8192-chars-rejected-while-8192-is-delivered-verbatim"
GROUP = "targets"
SERVICES = ["events", "sqs"]


def _constant_input(length: int) -> str:
    """A JSON object of exactly ``length`` ASCII characters."""
    doc = '{"pad":""}'
    return doc[:-2] + "q" * (length - len(doc)) + doc[-2:]


def _put_refused(events, **kw) -> tuple[str, str]:
    """(code, message) of a PutTargets expected to fail; an answer raises with what came back."""
    try:
        got = events.put_targets(**kw)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"PutTargets was expected to be refused but returned {got!r}")


def _gone(undo, missing: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise

    return run_undo


def _targets(events, bus: str, rule: str) -> list[dict]:
    found, token = [], None
    while True:
        kw = {"EventBusName": bus, "Rule": rule}
        if token:
            kw["NextToken"] = token
        page = events.list_targets_by_rule(**kw)
        found.extend(page["Targets"])
        token = page.get("NextToken")
        if not token:
            return found


def _receive_one(sqs, url: str, budget_s: float = 120.0) -> dict:
    """The first message delivered to ``url``, long-polling until ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10)
        if msgs.get("Messages"):
            return msgs["Messages"][0]
    raise AssertionError(f"no message reached the target queue within {budget_s}s")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:eventing",
    "concern:data-plane",
    "plane:control",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """A target's constant Input may hold at most 8192 characters: 8193 is refused and attaches
    nothing, while exactly 8192 is stored unchanged and replaces each matched event in delivery."""
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    stem = ctx.unique_name("sim2real-xsvc-evbinput-")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    queue_url = sqs.create_queue(QueueName=stem, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _gone(lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]

    events.create_event_bus(Name=stem, Tags=tag)
    ctx.on_cleanup(_gone(lambda: events.delete_event_bus(Name=stem), "ResourceNotFoundException"))
    rule_arn = events.put_rule(
        Name=stem,
        EventBusName=stem,
        EventPattern=json.dumps({"source": [f"{stem}.src"]}),
        Tags=tag,
    )["RuleArn"]
    ctx.on_cleanup(
        _gone(lambda: events.delete_rule(Name=stem, EventBusName=stem), "ResourceNotFoundException")
    )

    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps(policy)})

    def _remove_all() -> None:
        ids = [t["Id"] for t in _targets(events, stem, stem)]
        if ids:
            events.remove_targets(EventBusName=stem, Rule=stem, Ids=ids, Force=True)

    ctx.on_cleanup(_gone(_remove_all, "ResourceNotFoundException"))

    too_long = _constant_input(8193)
    got = _put_refused(
        events, EventBusName=stem, Rule=stem,
        Targets=[{"Id": "constant", "Arn": queue_arn, "Input": too_long}],
    )
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at 'targets.1.member.input' failed to "
        "satisfy constraint: Member must have length less than or equal to 8192",
    )
    assert got == want, f"an 8193-character Input gave {got[0]!r} ending {got[1][-120:]!r}"
    assert _targets(events, stem, stem) == [], "the refused PutTargets attached a target"

    at_limit = _constant_input(8192)
    put = events.put_targets(
        EventBusName=stem, Rule=stem,
        Targets=[{
            "Id": "constant", "Arn": queue_arn, "Input": at_limit,
            "RetryPolicy": {"MaximumRetryAttempts": 3, "MaximumEventAgeInSeconds": 300},
        }],
    )
    assert (put["FailedEntryCount"], put["FailedEntries"]) == (0, []), f"8192 chars refused: {put!r}"
    stored = _targets(events, stem, stem)
    assert [(t["Id"], t.get("Input")) for t in stored] == [("constant", at_limit)], (
        f"the stored target differs: ids {[t['Id'] for t in stored]!r}, "
        f"input lengths {[len(t.get('Input') or '') for t in stored]!r}"
    )

    sent = events.put_events(Entries=[{
        "EventBusName": stem, "Source": f"{stem}.src", "DetailType": "padded",
        "Detail": json.dumps({"marker": stem}),
    }])
    assert sent["FailedEntryCount"] == 0, f"PutEvents refused the event: {sent['Entries']!r}"

    body = _receive_one(sqs, queue_url)["Body"]
    assert body == at_limit, (
        f"the delivered body has {len(body)} characters and starts {body[:40]!r}; expected the "
        f"8192-character constant Input in place of the event"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
