"""create-thing-unknown-billing-group-rejected-known-group-read-back."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-thing-unknown-billing-group-rejected-known-group-read-back"
GROUP = "thing"
SERVICES = ["iot"]

_TYPE_DELETE_BUDGET_S = 450
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _gone_ok(undo, *absent_codes: str):
    """Wrap a delete so only the resource's own not-found codes count as already gone."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return _run


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _retire_type(iot, name):
    """Deprecate, then delete once IoT allows it: deletion is refused for 5 minutes after deprecation."""
    try:
        iot.deprecate_thing_type(thingTypeName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + _TYPE_DELETE_BUDGET_S
    for _ in range(12):
        try:
            iot.delete_thing_type(thingTypeName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "InvalidRequestException" or time.monotonic() > deadline:
                raise
        # poll-interval: deletion opens 5 minutes after deprecation, so a fast retry only adds calls
        time.sleep(40)
    raise AssertionError(f"thing type not deletable within {_TYPE_DELETE_BUDGET_S} s of deprecation")


def _billing_members(iot, group):
    """Thing names ListThingsInBillingGroup returns, every page followed."""
    names, token = [], None
    for _ in range(20):
        kwargs = {"billingGroupName": group}
        if token:
            kwargs["nextToken"] = token
        page = iot.list_things_in_billing_group(**kwargs)
        names += page["things"]
        token = page.get("nextToken")
        if not token:
            return names
    raise AssertionError("ListThingsInBillingGroup kept issuing tokens after 20 pages")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateThing naming a billing group that does not exist is refused and creates no thing; the
    same create naming a real group succeeds and DescribeThing returns each member it set.
    """
    iot = ctx.client("iot")
    type_name = ctx.unique_name("sim2real-thbg-type-")
    iot.create_thing_type(thingTypeName=type_name,
                          tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda n=type_name: _retire_type(iot, n))

    billing = ctx.unique_name("sim2real-thbg-bill-")
    iot.create_billing_group(billingGroupName=billing,
                             tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_gone_ok(lambda b=billing: iot.delete_billing_group(billingGroupName=b),
                            "ResourceNotFoundException"))
    missing = ctx.unique_name("sim2real-thbg-nobill-")
    attributes = {"serial": "A-0042", "site": "dock-3"}

    rejected_thing = ctx.unique_name("sim2real-thbg-rej-")
    ctx.on_cleanup(_gone_ok(lambda t=rejected_thing: iot.delete_thing(thingName=t),
                            "ResourceNotFoundException"))
    code, message = _refusal(lambda: iot.create_thing(
        thingName=rejected_thing,
        thingTypeName=type_name,
        attributePayload={"attributes": attributes},
        billingGroupName=missing,
    ))
    # the owner qualifier between the resource kind and the name is left free
    assert (code == "ResourceNotFoundException" and message.startswith("BillingGroup ")
            and message.endswith(f"{missing} not found.")), (
        f"an unknown billingGroupName got {code!r}: {message!r}"
    )
    absent_code, absent_message = _refusal(lambda: iot.describe_thing(thingName=rejected_thing))
    assert (absent_code == "ResourceNotFoundException" and absent_message.startswith("Thing ")
            and absent_message.endswith(f"{rejected_thing} not found.")), (
        f"the refused create left a thing behind: DescribeThing answered {absent_code!r}"
    )

    thing = ctx.unique_name("sim2real-thbg-ok-")
    created = iot.create_thing(
        thingName=thing,
        thingTypeName=type_name,
        attributePayload={"attributes": attributes},
        billingGroupName=billing,
    )
    ctx.on_cleanup(_gone_ok(lambda t=thing: iot.delete_thing(thingName=t),
                            "ResourceNotFoundException"))
    want_arn = f"arn:aws:iot:{ctx.region}:{ctx.account}:thing/{thing}"
    assert created["thingArn"] == want_arn, (
        f"CreateThing's thingArn is not the thing ARN of the account and Region: {created['thingArn']!r}"
    )
    assert _UUID.fullmatch(created["thingId"]), (
        f"CreateThing's thingId is not a UUID: {len(created['thingId'])} characters"
    )

    described = iot.describe_thing(thingName=thing)
    expected = {
        "thingName": thing,
        "thingTypeName": type_name,
        "billingGroupName": billing,
        "attributes": attributes,
    }
    for member, given in expected.items():
        assert described.get(member) == given, (
            f"{member}: created {given!r}, described {described.get(member)!r}"
        )
    assert described["thingArn"] == created["thingArn"], "DescribeThing's ARN differs from CreateThing's"
    assert described["thingId"] == created["thingId"], "DescribeThing's id differs from CreateThing's"
    assert described["version"] == 1, f"a new thing has version {described['version']!r}, not 1"

    deadline = time.monotonic() + 60
    while True:
        members = _billing_members(iot, billing)
        if thing in members:
            break
        assert time.monotonic() < deadline, (
            f"ListThingsInBillingGroup never listed the thing in 60 s; it holds {len(members)}"
        )
        time.sleep(2)
    assert rejected_thing not in members, "the refused thing is listed in the billing group"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
