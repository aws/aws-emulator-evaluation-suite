"""create-thing-into-missing-billing-group-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-thing-into-missing-billing-group-rejected"
GROUP = "billing-groups"
SERVICES = ["iot"]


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
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateThing naming a billing group that does not exist is refused and creates no thing;
    once that group exists the identical CreateThing succeeds and places the thing in it.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_CreateThing.html
    """
    iot = ctx.client("iot")
    group = ctx.unique_name("sim2real-absentbg-")
    thing = ctx.unique_name("sim2real-orphan-")

    # Registered before the refused call, so a thing an over-permissive answer creates is removed.
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))

    refused_code, refused_message = _refusal(lambda: iot.create_thing(thingName=thing, billingGroupName=group))
    assert refused_code == "ResourceNotFoundException", (
        f"CreateThing into a missing billing group answered {(refused_code, refused_message)!r}"
    )
    assert refused_message.startswith("BillingGroup ") and refused_message.endswith(" not found."), (
        f"CreateThing into a missing billing group answered message {refused_message!r}"
    )
    assert group in refused_message, f"the refusal does not name the missing billing group: {refused_message!r}"

    absent_code, absent_message = _refusal(lambda: iot.describe_thing(thingName=thing))
    assert absent_code == "ResourceNotFoundException", (
        f"DescribeThing after the refused create answered {(absent_code, absent_message)!r}; no thing may exist"
    )
    assert absent_message.startswith("Thing ") and absent_message.endswith(" not found."), (
        f"DescribeThing after the refused create answered message {absent_message!r}"
    )
    assert thing in absent_message, f"the not-found message does not name the thing: {absent_message!r}"

    iot.create_billing_group(billingGroupName=group, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(
        _teardown(lambda: iot.delete_billing_group(billingGroupName=group), "ResourceNotFoundException")
    )
    made = iot.create_thing(thingName=thing, billingGroupName=group)
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))
    assert made["thingName"] == thing, f"CreateThing answered thingName {made['thingName']!r}, expected {thing!r}"
    placed = iot.describe_thing(thingName=thing)
    assert placed.get("billingGroupName") == group, (
        f"the created thing reports billingGroupName {placed.get('billingGroupName')!r}, expected {group!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
