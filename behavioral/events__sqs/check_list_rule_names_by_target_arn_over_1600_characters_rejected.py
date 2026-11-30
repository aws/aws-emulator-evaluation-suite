"""list-rule-names-by-target-arn-over-1600-characters-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-rule-names-by-target-arn-over-1600-characters-rejected"
GROUP = "rule-lookup"
SERVICES = ["events", "sqs"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _rule_names(events, target_arn: str, bus: str) -> list[str]:
    names: list[str] = []
    kwargs = {"TargetArn": target_arn, "EventBusName": bus}
    while True:
        page = events.list_rule_names_by_target(**kwargs)
        names.extend(page["RuleNames"])
        if not page.get("NextToken"):
            return names
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListRuleNamesByTarget refuses a TargetArn of 1601 characters, answers one of exactly 1600 with
    no rules, and still resolves the queue a rule on the bus targets to that rule.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    bus = ctx.unique_name("sim2real-xsvc-lookup-")
    rule = ctx.unique_name("sim2real-xsvc-lookup-rule-")
    queue = ctx.unique_name("sim2real-xsvc-lookup-q-")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]

    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(
            lambda: sqs.delete_queue(QueueUrl=url),
            "AWS.SimpleQueueService.NonExistentQueue",
            "QueueDoesNotExist",
        )
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]

    events.create_event_bus(Name=bus, Tags=tag_list)
    ctx.on_cleanup(
        _teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException")
    )
    events.put_rule(
        Name=rule,
        EventBusName=bus,
        EventPattern=json.dumps({"source": ["sim2real.lookup"]}),
        State="DISABLED",
        Tags=tag_list,
    )
    ctx.on_cleanup(
        _teardown(
            lambda: events.delete_rule(Name=rule, EventBusName=bus), "ResourceNotFoundException"
        )
    )
    ctx.on_cleanup(
        _teardown(
            lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["q"]),
            "ResourceNotFoundException",
        )
    )
    put = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "q", "Arn": queue_arn}])
    assert put["FailedEntryCount"] == 0, f"PutTargets failed: {put['FailedEntries']!r}"

    # The target index may show a new target late; poll until it converges.
    deadline = time.monotonic() + 60
    found = _rule_names(events, queue_arn, bus)
    while found != [rule] and time.monotonic() < deadline:
        time.sleep(3)
        found = _rule_names(events, queue_arn, bus)
    assert found == [rule], f"the queue's ARN resolved to rules {found!r}, expected only this rule"

    # The queue ARN padded with a trailing path names no target but has a legal length.
    at_limit = queue_arn + "/" + "x" * (1600 - len(queue_arn) - 1)
    assert len(at_limit) == 1600, f"built a {len(at_limit)}-character ARN, expected 1600"
    assert _rule_names(events, at_limit, bus) == [], "a 1600-character ARN matched a rule"

    too_long = at_limit + "x"
    code, message = _refusal(
        lambda: events.list_rule_names_by_target(TargetArn=too_long, EventBusName=bus)
    )
    expected = (
        f"1 validation error detected: Value '{too_long}' at 'targetArn' failed to satisfy "
        "constraint: Member must have length less than or equal to 1600"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"a 1601-character TargetArn gave {code!r} with message ending {message[-200:]!r}, "
        f"expected ValidationException ending {expected[-200:]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
