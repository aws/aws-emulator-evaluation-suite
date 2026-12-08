"""get-event-trigger-reflects-update-and-is-gone-after-delete."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-event-trigger-reflects-update-and-is-gone-after-delete"
GROUP = "event-triggers"
SERVICES = ["customer-profiles"]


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


def _outcome(fn) -> tuple:
    """``("ok", response)`` when ``fn`` succeeds, else the ``(code, message)`` it was refused with."""
    try:
        return "ok", fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]


def _poll(read, done, ctx, what: str):
    """``read()`` until ``done`` holds for it, within a budget drawn from the check's time left."""
    deadline = time.monotonic() + max(10.0, min(60.0, ctx.time_left() - 60))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(1)


def _condition(first_name: str) -> list:
    return [
        {
            "EventTriggerDimensions": [
                {
                    "ObjectAttributes": [
                        {
                            "FieldName": "GivenName",
                            "ComparisonOperator": "INCLUSIVE",
                            "Values": [first_name],
                        }
                    ]
                }
            ],
            "LogicalOperator": "ANY",
        }
    ]


def _listed_names(cp, domain: str) -> set:
    names, token = set(), None
    for _ in range(20):
        kwargs = {"DomainName": domain}
        if token:
            kwargs["NextToken"] = token
        page = cp.list_event_triggers(**kwargs)
        names.update(i["EventTriggerName"] for i in page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return names
    raise AssertionError("ListEventTriggers kept returning a NextToken after 20 pages")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetEventTrigger returns the trigger as created, then the updated conditions and description,
    keeps CreatedAt across the update; after DeleteEventTrigger the get, the list and an update
    of the same name all find no trigger.
    """
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-et-dom-")
    otype = ctx.unique_name("sim2real_et_obj_").replace("-", "_")
    trigger = ctx.unique_name("sim2real-et-trg-")

    cp.create_domain(DomainName=domain, DefaultExpirationDays=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException")
    )
    cp.put_profile_object_type(
        DomainName=domain,
        ObjectTypeName=otype,
        Description="synthetic contact records",
        Fields={
            "RecordId": {"Source": "_source.RecordId", "Target": "_profile.AccountNumber",
                         "ContentType": "STRING"},
            "GivenName": {"Source": "_source.GivenName", "Target": "_profile.FirstName",
                          "ContentType": "STRING"},
        },
        Keys={"RecordId": [{"StandardIdentifiers": ["PROFILE", "UNIQUE"],
                            "FieldNames": ["RecordId"]}]},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_profile_object_type(DomainName=domain, ObjectTypeName=otype),
        "ResourceNotFoundException",
    ))

    created = cp.create_event_trigger(
        DomainName=domain,
        EventTriggerName=trigger,
        ObjectTypeName=otype,
        Description="first revision",
        EventTriggerConditions=_condition("Jane"),
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_event_trigger(DomainName=domain, EventTriggerName=trigger),
        "ResourceNotFoundException",
    ))
    assert created["EventTriggerName"] == trigger, f"create echoed {created['EventTriggerName']!r}"

    first = cp.get_event_trigger(DomainName=domain, EventTriggerName=trigger)
    assert first["EventTriggerName"] == trigger, f"get returned name {first['EventTriggerName']!r}"
    assert first["ObjectTypeName"] == otype, f"get returned object type {first['ObjectTypeName']!r}"
    assert first["Description"] == "first revision", f"get returned {first.get('Description')!r}"
    attrs = first["EventTriggerConditions"][0]["EventTriggerDimensions"][0]["ObjectAttributes"][0]
    assert (attrs["FieldName"], attrs["ComparisonOperator"], attrs["Values"]) == (
        "GivenName", "INCLUSIVE", ["Jane"]
    ), f"get returned condition {attrs!r}"
    assert first["EventTriggerConditions"][0]["LogicalOperator"] == "ANY", (
        f"get returned operator {first['EventTriggerConditions'][0]['LogicalOperator']!r}"
    )
    assert first["Tags"] == {"sim2real": CHECK}, f"get returned tags {first.get('Tags')!r}"
    assert trigger in _listed_names(cp, domain), "ListEventTriggers does not list the new trigger"

    cp.update_event_trigger(
        DomainName=domain,
        EventTriggerName=trigger,
        Description="second revision",
        EventTriggerConditions=_condition("Mary"),
    )
    second = _poll(lambda: cp.get_event_trigger(DomainName=domain, EventTriggerName=trigger),
                   lambda r: r.get("Description") == "second revision", ctx,
                   "GetEventTrigger to show the update")
    attrs = second["EventTriggerConditions"][0]["EventTriggerDimensions"][0]["ObjectAttributes"][0]
    assert attrs["Values"] == ["Mary"], f"after update, get returned values {attrs['Values']!r}"
    assert second["ObjectTypeName"] == otype, f"update moved the object type to {second['ObjectTypeName']!r}"
    assert second["CreatedAt"] == first["CreatedAt"], (
        f"CreatedAt changed across the update: {first['CreatedAt']!r} -> {second['CreatedAt']!r}"
    )

    deleted = cp.delete_event_trigger(DomainName=domain, EventTriggerName=trigger)
    assert deleted.get("Message") == "Deleted", f"delete answered {deleted.get('Message')!r}"
    missing = ("ResourceNotFoundException", f"Event trigger with name {trigger} not found")
    got = _poll(lambda: _outcome(lambda: cp.get_event_trigger(DomainName=domain,
                                                               EventTriggerName=trigger)),
                lambda r: r[0] != "ok", ctx, "GetEventTrigger to stop finding the deleted trigger")
    assert got == missing, f"after delete, get answered {got!r}"
    listed = _poll(lambda: _listed_names(cp, domain), lambda names: trigger not in names, ctx,
                   "ListEventTriggers to drop the deleted trigger")
    assert trigger not in listed, "ListEventTriggers still lists the deleted trigger"
    revived = _outcome(lambda: cp.update_event_trigger(
        DomainName=domain, EventTriggerName=trigger, Description="third revision",
        EventTriggerConditions=_condition("Ann"),
    ))
    assert revived == (
        "ResourceNotFoundException", f"Event Trigger with name {trigger} not found"
    ), f"an update of the deleted trigger answered {revived!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
