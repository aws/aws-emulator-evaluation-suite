"""put-targets-empty-and-over-100-entry-lists-rejected."""
from __future__ import annotations

import json

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-targets-empty-and-over-100-entry-lists-rejected"
GROUP = "targets"
SERVICES = ["events"]


def _put_refused(events, bus: str, rule: str, targets: list) -> tuple[str, str]:
    """(code, message) of a PutTargets expected to fail; an answer raises with what came back."""
    try:
        got = events.put_targets(EventBusName=bus, Rule=rule, Targets=targets)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"PutTargets of {len(targets)} entries was expected to be refused: {got!r}")


def _gone(undo, missing: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise

    return run_undo


def _target_ids(events, bus: str, rule: str) -> list[str]:
    ids, token = [], None
    while True:
        kw = {"EventBusName": bus, "Rule": rule}
        if token:
            kw["NextToken"] = token
        page = events.list_targets_by_rule(**kw)
        ids.extend(t["Id"] for t in page["Targets"])
        token = page.get("NextToken")
        if not token:
            return sorted(ids)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutTargets takes 1 to 100 entries per request: an empty list and a 101-entry list are refused
    as validation errors and attach nothing, while a single entry is attached."""
    events = ctx.client("events")
    unvalidated = ctx.client("events", config=Config(parameter_validation=False))
    sqs = ctx.client("sqs")
    stem = ctx.unique_name("sim2real-evbtcount-")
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
    events.put_rule(
        Name=stem,
        EventBusName=stem,
        EventPattern=json.dumps({"source": [f"{stem}.never"]}),
        Tags=tag,
    )
    ctx.on_cleanup(
        _gone(lambda: events.delete_rule(Name=stem, EventBusName=stem), "ResourceNotFoundException")
    )

    def _remove_all() -> None:
        ids = _target_ids(events, stem, stem)
        if ids:
            events.remove_targets(EventBusName=stem, Rule=stem, Ids=ids, Force=True)

    ctx.on_cleanup(_gone(_remove_all, "ResourceNotFoundException"))

    empty = _put_refused(unvalidated, stem, stem, [])
    assert empty == (
        "ValidationException",
        "1 validation error detected: Value '[]' at 'targets' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1",
    ), f"an empty Targets list gave {empty!r}"

    many = [{"Id": f"t{i:03d}", "Arn": queue_arn} for i in range(101)]
    over = _put_refused(events, stem, stem, many)
    # The message echoes the service's own rendering of all 101 targets; grade the clauses around it.
    code, message = over
    echoed, sep, constraint = message.rpartition("' at 'targets' ")
    opening, _, _ = echoed.partition("Value '")
    assert (code, opening, sep, constraint) == (
        "ValidationException",
        "1 validation error detected: ",
        "' at 'targets' ",
        "failed to satisfy constraint: Member must have length less than or equal to 100",
    ), f"101 entries gave {code!r} opening {message[:40]!r} ending {message[-100:]!r}"

    assert _target_ids(events, stem, stem) == [], "a refused PutTargets attached targets"

    one = events.put_targets(EventBusName=stem, Rule=stem, Targets=[{"Id": "t000", "Arn": queue_arn}])
    assert (one["FailedEntryCount"], one["FailedEntries"]) == (0, []), f"one entry was not attached: {one!r}"
    attached = _target_ids(events, stem, stem)
    assert attached == ["t000"], f"after a one-entry PutTargets the rule lists {attached!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
