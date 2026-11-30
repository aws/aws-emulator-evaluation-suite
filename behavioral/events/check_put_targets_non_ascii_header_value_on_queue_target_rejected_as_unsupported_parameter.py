"""put-targets-non-ascii-header-value-on-queue-target-rejected-as-unsupported-parameter."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-targets-non-ascii-header-value-on-queue-target-rejected-as-unsupported-parameter"
GROUP = "targets"
SERVICES = ["events"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_KEY_PATTERN = "^[!#$%&'*+-.^_`|~0-9a-zA-Z]+$"


def _refusal(call):
    """The (code, message) ``call`` is refused with; an accepted call fails the check."""
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused, yet it returned {out!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _target_ids(ev, rule: str, bus: str) -> list:
    pages = ev.get_paginator("list_targets_by_rule").paginate(Rule=rule, EventBusName=bus)
    return sorted(t["Id"] for page in pages for t in page["Targets"])


def _with_headers(target_id: str, arn: str, headers: dict) -> dict:
    return {"Id": target_id, "Arn": arn, "HttpParameters": {"HeaderParameters": headers}}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On a queue target a non-ASCII header value is refused as an unsupported HttpParameters
    target, not by the value pattern, while a malformed header key fails request validation.
    """
    ev = ctx.client("events")
    sqs = ctx.client("sqs")

    queue = ctx.unique_name("sim2real-thv-q-")
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]

    bus = ctx.unique_name("sim2real-thv-bus-")
    ev.create_event_bus(Name=bus, Tags=_TAGS)
    ctx.on_cleanup(_teardown(lambda: ev.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    # A disabled rule matches nothing, so no target stored here is ever invoked.
    rule = ctx.unique_name("sim2real-thv-rule-")
    ev.put_rule(
        Name=rule,
        EventBusName=bus,
        EventPattern=json.dumps({"source": ["sim2real.header-value"]}),
        State="DISABLED",
        Tags=_TAGS,
    )
    ctx.on_cleanup(
        _teardown(lambda: ev.delete_rule(Name=rule, EventBusName=bus), "ResourceNotFoundException")
    )

    got = _refusal(
        lambda: ev.put_targets(
            Rule=rule,
            EventBusName=bus,
            Targets=[_with_headers("hv-value", queue_arn, {"X-Sample": "café"})],
        )
    )
    want = ("ValidationException", "Parameter(s) HttpParameters not supported for target: hv-value.")
    assert got == want, f"a non-ASCII header value answered {got!r}, expected {want!r}"

    got = _refusal(
        lambda: ev.put_targets(
            Rule=rule,
            EventBusName=bus,
            Targets=[_with_headers("hv-key", queue_arn, {"X Sample": "cafe"})],
        )
    )
    want = (
        "ValidationException",
        "1 validation error detected: Value '{X Sample=cafe}' at "
        "'targets.1.member.httpParameters.headerParameters' failed to satisfy constraint: "
        "Map keys must satisfy constraint: [Member must have length less than or equal to 512, "
        "Member must have length greater than or equal to 0, "
        f"Member must satisfy regular expression pattern: {_KEY_PATTERN}]",
    )
    assert got == want, f"a header key with a space answered {got!r}, expected {want!r}"
    assert _target_ids(ev, rule, bus) == [], "a refused target was stored on the rule"

    out = ev.put_targets(
        Rule=rule, EventBusName=bus, Targets=[{"Id": "hv-plain", "Arn": queue_arn}]
    )
    ctx.on_cleanup(
        _teardown(
            lambda: ev.remove_targets(Rule=rule, EventBusName=bus, Ids=["hv-plain"]),
            "ResourceNotFoundException",
        )
    )
    assert out["FailedEntryCount"] == 0, f"the plain target was refused: {out['FailedEntries']!r}"
    stored = _target_ids(ev, rule, bus)
    assert stored == ["hv-plain"], f"the rule holds targets {stored!r}, expected only 'hv-plain'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
