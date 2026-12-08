"""calculated-attribute-for-profile-sums-spend-of-ingested-objects."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "calculated-attribute-for-profile-sums-spend-of-ingested-objects"
GROUP = "data-plane"
SERVICES = ["customer-profiles"]

_NOT_FOUND = "ResourceNotFoundException"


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


def _wait_for(ctx, read, done, what: str, budget_s: float = 240.0):
    """Re-read until ``done(result)`` holds, bounded by the budget and the time the check has left."""
    deadline = time.monotonic() + max(20.0, min(budget_s, ctx.time_left() - 60.0))
    last = None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read was {last!r}")
        time.sleep(2)


def _purchase(ref: str, purchase: str, spend: int) -> str:
    return json.dumps({"ref": ref, "purchase": purchase, "spend": str(spend)})


def _own_item(cp, domain: str, profile_id: str, attr: str):
    """The item for ``attr`` in ListCalculatedAttributesForProfile, following every page."""
    kwargs = {"DomainName": domain, "ProfileId": profile_id, "MaxResults": 100}
    while True:
        page = cp.list_calculated_attributes_for_profile(**kwargs)
        for item in page["Items"]:
            if item["CalculatedAttributeName"] == attr:
                return item
        if not page.get("NextToken") or not page["Items"]:
            return None
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A SUM calculated attribute read for a profile totals the objects ingested after it was
    defined, agrees with the per-profile listing, and moves to the new total when another
    object of the same profile arrives.
    """
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-behav-cpsum-")
    otype = ctx.unique_name("sim2real_behav_purchase_")
    attr = ctx.unique_name("sim2real-behav-totalspend-")
    ref = ctx.unique_name("sim2real-ref-")

    cp.create_domain(DomainName=domain, DefaultExpirationDays=7, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain), _NOT_FOUND))

    cp.put_profile_object_type(
        DomainName=domain,
        ObjectTypeName=otype,
        Description="purchases that carry a spend amount",
        AllowProfileCreation=True,
        Fields={
            "ref": {"Source": "_source.ref", "Target": "_profile.AccountNumber", "ContentType": "STRING"},
            "purchase": {"Source": "_source.purchase", "Target": "_profile.Attributes.purchase", "ContentType": "STRING"},
            "spend": {"Source": "_source.spend", "Target": "_profile.Attributes.spend", "ContentType": "NUMBER"},
        },
        Keys={
            "refKey": [{"StandardIdentifiers": ["PROFILE"], "FieldNames": ["ref"]}],
            "purchaseKey": [{"StandardIdentifiers": ["UNIQUE"], "FieldNames": ["purchase"]}],
        },
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_profile_object_type(DomainName=domain, ObjectTypeName=otype), _NOT_FOUND))

    created = cp.create_calculated_attribute_definition(
        DomainName=domain,
        CalculatedAttributeName=attr,
        DisplayName="total spend",
        AttributeDetails={"Attributes": [{"Name": "spend"}], "Expression": f"{{{otype}.spend}}"},
        Statistic="SUM",
        Conditions={"Range": {"Value": 30, "Unit": "DAYS"}},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_calculated_attribute_definition(DomainName=domain, CalculatedAttributeName=attr),
        _NOT_FOUND))
    assert created["CalculatedAttributeName"] == attr, (
        f"create echoed name {created['CalculatedAttributeName']!r}, expected the requested one")

    for purchase, spend in (("p1", 12), ("p2", 30)):
        key = cp.put_profile_object(
            DomainName=domain, ObjectTypeName=otype, Object=_purchase(ref, f"{ref}-{purchase}", spend)
        )["ProfileObjectUniqueKey"]
        assert key, f"PutProfileObject returned no ProfileObjectUniqueKey for {purchase!r}"

    found = _wait_for(
        ctx,
        lambda: cp.search_profiles(DomainName=domain, KeyName="_account", Values=[ref])["Items"],
        lambda items: len(items) == 1,
        "one profile created from the purchase objects",
    )
    profile_id = found[0]["ProfileId"]
    assert len(profile_id) == 32 and all(c in "0123456789abcdef" for c in profile_id), (
        f"profile id has the wrong shape: length {len(profile_id)}")

    def read_value():
        return cp.get_calculated_attribute_for_profile(
            DomainName=domain, ProfileId=profile_id, CalculatedAttributeName=attr)

    got = _wait_for(ctx, read_value, lambda r: r.get("Value") is not None and float(r["Value"]) == 42.0,
                    "the profile's total spend reaching 12 + 30")
    assert got["CalculatedAttributeName"] == attr, f"read named {got['CalculatedAttributeName']!r}"
    assert got["DisplayName"] == "total spend", f"read carried display name {got['DisplayName']!r}"

    listed = _wait_for(ctx, lambda: _own_item(cp, domain, profile_id, attr),
                       lambda item: item is not None and item.get("Value") is not None
                       and float(item["Value"]) == 42.0,
                       "the per-profile listing showing the same total")
    assert listed["DisplayName"] == "total spend", f"listing carried display name {listed['DisplayName']!r}"

    cp.put_profile_object(DomainName=domain, ObjectTypeName=otype, Object=_purchase(ref, f"{ref}-p3", 8))
    moved = _wait_for(ctx, read_value, lambda r: r.get("Value") is not None and float(r["Value"]) == 50.0,
                      "the total moving to 50 after a third purchase of 8")
    assert float(moved["Value"]) == 50.0, f"total after the third purchase was {moved['Value']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
