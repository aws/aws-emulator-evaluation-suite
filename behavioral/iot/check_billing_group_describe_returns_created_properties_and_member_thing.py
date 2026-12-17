"""billing-group-describe-returns-created-properties-and-member-thing."""
from __future__ import annotations

import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "billing-group-describe-returns-created-properties-and-member-thing"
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


def _listed_groups(iot, prefix: str) -> dict:
    """ListBillingGroups under ``prefix``, every page, as name -> arn."""
    found: dict = {}
    for page in iot.get_paginator("list_billing_groups").paginate(namePrefixFilter=prefix):
        for item in page["billingGroups"]:
            found[item["groupName"]] = item["groupArn"]
    return found


def _poll(read, ok, what: str, budget_s: float = 30.0):
    """``read()`` until ``ok(value)``; raises naming the last value read."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read was {value!r}")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeBillingGroup returns the name, description and identifiers CreateBillingGroup set,
    ListBillingGroups names the same ARN, and a thing created into the group reports it as its own.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/tagging-iot-billing-groups.html
    """
    iot = ctx.client("iot")
    group = ctx.unique_name("sim2real-billgrp-")
    thing = ctx.unique_name("sim2real-billthing-")
    description = "Metered sensors on the north loading dock"
    uuid_shape = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"

    before = datetime.now(timezone.utc)
    created = iot.create_billing_group(
        billingGroupName=group,
        billingGroupProperties={"billingGroupDescription": description},
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _teardown(lambda: iot.delete_billing_group(billingGroupName=group), "ResourceNotFoundException")
    )
    assert created["billingGroupName"] == group, (
        f"CreateBillingGroup answered name {created['billingGroupName']!r}, expected {group!r}"
    )
    arn_shape = rf"^arn:aws[a-z-]*:iot:{re.escape(ctx.region)}:{ctx.account}:billinggroup/{re.escape(group)}$"
    assert re.match(arn_shape, created["billingGroupArn"]), (
        f"billingGroupArn has an unexpected shape: {created['billingGroupArn']!r}"
    )
    assert re.match(uuid_shape, created["billingGroupId"]), (
        f"CreateBillingGroup answered a billingGroupId that is not a UUID: {created['billingGroupId']!r}"
    )

    described = iot.describe_billing_group(billingGroupName=group)
    assert described["billingGroupName"] == group, (
        f"DescribeBillingGroup name {described['billingGroupName']!r}, expected {group!r}"
    )
    assert described["billingGroupArn"] == created["billingGroupArn"], (
        "DescribeBillingGroup returned a different ARN from the one CreateBillingGroup answered"
    )
    assert described["billingGroupId"] == created["billingGroupId"], (
        "DescribeBillingGroup returned a different billingGroupId from the one CreateBillingGroup answered"
    )
    got_description = described["billingGroupProperties"]["billingGroupDescription"]
    assert got_description == description, (
        f"billingGroupDescription read back as {got_description!r}, expected {description!r}"
    )
    assert described["version"] == 1, f"a new billing group has version {described['version']!r}, expected 1"
    created_at = described["billingGroupMetadata"].get("creationDate")
    window = timedelta(minutes=5)
    assert isinstance(created_at, datetime), f"billingGroupMetadata.creationDate is {created_at!r}, not a timestamp"
    assert before - window <= created_at <= datetime.now(timezone.utc) + window, (
        f"billingGroupMetadata.creationDate {created_at.isoformat()} is not near the create at {before.isoformat()}"
    )

    listed = _poll(
        lambda: _listed_groups(iot, group),
        lambda found: group in found,
        f"ListBillingGroups under {group!r} never named the new group",
    )
    assert listed[group] == created["billingGroupArn"], (
        "ListBillingGroups names the group with a different ARN from the one CreateBillingGroup answered"
    )

    tag_pages = iot.get_paginator("list_tags_for_resource").paginate(resourceArn=created["billingGroupArn"])
    tag_map = {t["Key"]: t["Value"] for page in tag_pages for t in page["tags"]}
    assert tag_map == {"sim2real": CHECK}, f"the group's tags read back as {tag_map!r}"

    iot.create_thing(thingName=thing, billingGroupName=group)
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))
    member = iot.describe_thing(thingName=thing)
    assert member.get("billingGroupName") == group, (
        f"DescribeThing reports billingGroupName {member.get('billingGroupName')!r}, expected {group!r}"
    )
    members = _poll(
        lambda: [
            name
            for page in iot.get_paginator("list_things_in_billing_group").paginate(billingGroupName=group)
            for name in page["things"]
        ],
        lambda names: thing in names,
        f"ListThingsInBillingGroup never listed {thing!r}",
    )
    assert members == [thing], f"ListThingsInBillingGroup lists {members!r}, expected only the new thing"

    iot.delete_thing(thingName=thing)
    iot.delete_billing_group(billingGroupName=group)
    gone_code, gone_message = _refusal(lambda: iot.describe_billing_group(billingGroupName=group))
    assert gone_code == "ResourceNotFoundException", f"DescribeBillingGroup after the delete answered {(gone_code, gone_message)!r}"
    assert gone_message.startswith("BillingGroup ") and gone_message.endswith(" not found."), (
        f"DescribeBillingGroup after the delete answered message {gone_message!r}"
    )
    assert group in gone_message, f"the not-found message does not name the deleted group: {gone_message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
