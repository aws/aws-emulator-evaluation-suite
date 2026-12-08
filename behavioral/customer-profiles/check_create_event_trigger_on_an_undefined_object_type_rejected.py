"""create-event-trigger-on-an-undefined-object-type-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-trigger-on-an-undefined-object-type-rejected"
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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _trigger_kwargs(domain: str, name: str, otype: str) -> dict:
    return {
        "DomainName": domain,
        "EventTriggerName": name,
        "ObjectTypeName": otype,
        "EventTriggerConditions": [{
            "EventTriggerDimensions": [{"ObjectAttributes": [
                {"FieldName": "Tier", "ComparisonOperator": "INCLUSIVE", "Values": ["gold"]}
            ]}],
            "LogicalOperator": "ALL",
        }],
        "Tags": {"sim2real": CHECK},
    }


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """CreateEventTrigger naming an object type the domain does not define is refused and leaves no
    trigger, while the same request naming a defined object type creates one GetEventTrigger reads.
    """
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-etr-dom-")
    defined = ctx.unique_name("sim2real_etr_obj_").replace("-", "_")
    undefined = ctx.unique_name("sim2real_etr_none_").replace("-", "_")
    refused_name = ctx.unique_name("sim2real-etr-bad-")
    accepted_name = ctx.unique_name("sim2real-etr-ok-")

    cp.create_domain(DomainName=domain, DefaultExpirationDays=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException")
    )
    cp.put_profile_object_type(
        DomainName=domain,
        ObjectTypeName=defined,
        Description="synthetic loyalty records",
        Fields={
            "MemberId": {"Source": "_source.MemberId", "Target": "_profile.AccountNumber",
                         "ContentType": "STRING"},
            "Tier": {"Source": "_source.Tier", "Target": "_profile.Attributes.Tier",
                     "ContentType": "STRING"},
        },
        Keys={"MemberId": [{"StandardIdentifiers": ["PROFILE", "UNIQUE"],
                            "FieldNames": ["MemberId"]}]},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_profile_object_type(DomainName=domain, ObjectTypeName=defined),
        "ResourceNotFoundException",
    ))

    # Registered before the call: a target that wrongly accepts it still has its trigger removed.
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_event_trigger(DomainName=domain, EventTriggerName=refused_name),
        "ResourceNotFoundException",
    ))
    got = _refusal(lambda: cp.create_event_trigger(**_trigger_kwargs(domain, refused_name, undefined)))
    assert got == ("ResourceNotFoundException", f"Object type with name {undefined} not found"), f"undefined object type answered {got!r}"
    absent = _refusal(lambda: cp.get_event_trigger(DomainName=domain, EventTriggerName=refused_name))
    assert absent == (
        "ResourceNotFoundException", f"Event trigger with name {refused_name} not found"
    ), f"the refused trigger reads as {absent!r}"

    created = cp.create_event_trigger(**_trigger_kwargs(domain, accepted_name, defined))
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_event_trigger(DomainName=domain, EventTriggerName=accepted_name),
        "ResourceNotFoundException",
    ))
    assert created["ObjectTypeName"] == defined, f"create echoed {created['ObjectTypeName']!r}"
    read = cp.get_event_trigger(DomainName=domain, EventTriggerName=accepted_name)
    assert (read["EventTriggerName"], read["ObjectTypeName"]) == (accepted_name, defined), (
        f"the accepted trigger reads as name match {read['EventTriggerName'] == accepted_name}, "
        f"object type {read['ObjectTypeName']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
