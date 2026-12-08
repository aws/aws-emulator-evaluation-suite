"""update-event-trigger-rejects-an-object-type-the-domain-lacks."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-event-trigger-rejects-an-object-type-the-domain-lacks"
GROUP = "event-triggers"
SERVICES = ["customer-profiles"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _object_type(cp, domain: str, name: str, what: str) -> None:
    cp.put_profile_object_type(
        DomainName=domain,
        ObjectTypeName=name,
        Description=what,
        Fields={
            "cardNo": {"Source": "_source.cardNo", "Target": "_profile.AccountNumber", "ContentType": "STRING"},
            "status": {"Source": "_source.status", "Target": "_profile.Attributes.status", "ContentType": "STRING"},
        },
        Keys={"_account": [{"StandardIdentifiers": ["PROFILE", "UNIQUE"], "FieldNames": ["cardNo"]}]},
        Tags={"sim2real": CHECK},
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Retargeting an event trigger at an object type the domain does not define is refused and
    leaves the trigger as it was; the same update succeeds once the object type exists.
    """
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-behav-cpetu-")
    trigger = ctx.unique_name("sim2real-behav-lapse-")
    original, later = "CardIssued", "CardRenewed"

    cp.create_domain(DomainName=domain, DefaultExpirationDays=7, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException"))
    _object_type(cp, domain, original, "cards issued to members")

    conditions = [{
        "EventTriggerDimensions": [{"ObjectAttributes": [
            {"FieldName": "status", "ComparisonOperator": "ENDS_WITH", "Values": ["lapsed"]},
        ]}],
        "LogicalOperator": "NONE",
    }]
    cp.create_event_trigger(
        DomainName=domain, EventTriggerName=trigger, ObjectTypeName=original,
        Description="cards not lapsed", EventTriggerConditions=conditions, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_event_trigger(DomainName=domain, EventTriggerName=trigger),
        "ResourceNotFoundException",
    ))

    control = cp.update_event_trigger(DomainName=domain, EventTriggerName=trigger, Description="cards still current")
    assert control["Description"] == "cards still current", f"control update stored {control.get('Description')!r}"

    def retarget():
        return cp.update_event_trigger(
            DomainName=domain, EventTriggerName=trigger, ObjectTypeName=later,
            EventTriggerConditions=conditions,
        )

    refused = _refusal(retarget)
    assert refused == ("ResourceNotFoundException", f"Object type with name {later} not found"), (
        f"retargeting at an undefined object type answered {refused!r}"
    )

    after = cp.get_event_trigger(DomainName=domain, EventTriggerName=trigger)
    assert (after["ObjectTypeName"], after["Description"]) == (original, "cards still current"), (
        f"the refused update changed the trigger: {after.get('ObjectTypeName')!r}, {after.get('Description')!r}"
    )
    assert after["EventTriggerConditions"] == conditions, (
        f"the refused update left conditions {after.get('EventTriggerConditions')!r}"
    )

    _object_type(cp, domain, later, "cards renewed for members")
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_profile_object_type(DomainName=domain, ObjectTypeName=later),
        "ResourceNotFoundException",
    ))
    accepted = retarget()
    assert accepted["ObjectTypeName"] == later, f"the restored update stored {accepted.get('ObjectTypeName')!r}"
    final = cp.get_event_trigger(DomainName=domain, EventTriggerName=trigger)
    assert final["ObjectTypeName"] == later, f"GetEventTrigger reads object type {final.get('ObjectTypeName')!r}"
    assert final["EventTriggerConditions"] == conditions, (
        f"conditions read back as {final.get('EventTriggerConditions')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
