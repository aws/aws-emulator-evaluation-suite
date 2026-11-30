"""input-template-of-8192-characters-delivers-rendered-and-8193-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "input-template-of-8192-characters-delivers-rendered-and-8193-rejected"
GROUP = "input-transformer"
SERVICES = ["events", "sqs"]

_SOURCE = "sim2real.template.check"
_HEAD = '{"m":<m>,"p":"'
_TAIL = '"}'


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone (references/cleanup-and-leaks.md).
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _template(length: int) -> tuple[str, str]:
    """A JSON template of exactly ``length`` characters and the padding string it carries."""
    pad_len = length - len(_HEAD) - len(_TAIL)
    pad = ("0123456789abcdef" * (pad_len // 16 + 1))[:pad_len]
    return _HEAD + pad + _TAIL, pad


def _first_body(sqs, url: str, budget_s: float = 120.0) -> str:
    """The body of the first message the queue yields within ``budget_s`` seconds."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=10)
        if got.get("Messages"):
            return got["Messages"][0]["Body"]
    raise AssertionError(f"no message reached the target queue within {budget_s}s")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A rule target with an 8192-character InputTemplate delivers the template rendered with the
    event's value, and an 8193-character template is refused without replacing the stored one.
    """
    ev = ctx.client("events")
    sqs = ctx.client("sqs")

    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-tmpl-"),
                                 tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    bus = ctx.unique_name("sim2real-tmpl-bus-")
    ev.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ev.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    rule = ctx.unique_name("sim2real-tmpl-rule-")
    rule_arn = ev.put_rule(Name=rule, EventBusName=bus,
                           EventPattern=json.dumps({"source": [_SOURCE]}),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: ev.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]})})

    at_limit, pad = _template(8192)
    paths = {"m": "$.detail.marker"}
    put = ev.put_targets(Rule=rule, EventBusName=bus, Targets=[{
        "Id": "render", "Arn": queue_arn,
        "InputTransformer": {"InputPathsMap": paths, "InputTemplate": at_limit}}])
    ctx.on_cleanup(_teardown(lambda: ev.remove_targets(Rule=rule, EventBusName=bus, Ids=["render"]),
                             "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"the 8192-character template was not stored: {put!r}"

    past_limit, _ = _template(8193)
    got = _refusal(lambda: ev.put_targets(Rule=rule, EventBusName=bus, Targets=[{
        "Id": "render", "Arn": queue_arn,
        "InputTransformer": {"InputPathsMap": paths, "InputTemplate": past_limit}}]))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{past_limit}' at "
        "'targets.1.member.inputTransformer.inputTemplate' failed to satisfy constraint: "
        "Member must have length less than or equal to 8192",
    ), f"an 8193-character template was answered with {got[0]!r} / {got[1][:200]!r}"

    targets = ev.list_targets_by_rule(Rule=rule, EventBusName=bus)["Targets"]
    kept = [t["InputTransformer"]["InputTemplate"] for t in targets if t["Id"] == "render"]
    assert kept == [at_limit], (
        f"after the refused update the target holds templates of lengths {[len(k) for k in kept]!r}"
    )

    marker = ctx.unique_name("mark-")
    sent = ev.put_events(Entries=[{"EventBusName": bus, "Source": _SOURCE,
                                   "DetailType": "template-limit",
                                   "Detail": json.dumps({"marker": marker})}])
    assert sent["FailedEntryCount"] == 0, f"PutEvents did not accept the event: {sent['Entries']!r}"

    body = _first_body(sqs, queue_url)
    assert len(body) == 8192 - len("<m>") + len(json.dumps(marker)), (
        f"the delivered body has {len(body)} characters, not the template's with the value inlined"
    )
    rendered = json.loads(body)
    assert rendered == {"m": marker, "p": pad}, (
        f"the delivered body rendered to keys {sorted(rendered)!r} with m={rendered.get('m')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
