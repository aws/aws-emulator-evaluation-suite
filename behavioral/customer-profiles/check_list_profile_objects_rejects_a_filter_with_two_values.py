"""list-profile-objects-rejects-a-filter-with-two-values."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-profile-objects-rejects-a-filter-with-two-values"
GROUP = "profile-objects"
SERVICES = ["customer-profiles"]

_TYPE = "sim2realShipment"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted, answering {answer!r}")


def _drop(call, *gone: str):
    """Run a delete; only the codes in ``gone`` mean there was nothing left to delete."""

    def undo() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return undo


def _profile_for(cp, domain: str, email: str, budget_s: float) -> str:
    """The id of the profile the shipment object created, once search indexes it."""
    stop = time.monotonic() + budget_s
    while True:
        hits = cp.search_profiles(DomainName=domain, KeyName="shipEmail", Values=[email])["Items"]
        if hits:
            return hits[0]["ProfileId"]
        if time.monotonic() > stop:
            raise AssertionError(f"no profile was indexed under shipEmail={email!r} in {budget_s}s")
        time.sleep(2)


def _listed(cp, domain: str, profile: str, want: int, budget_s: float, **extra) -> list:
    """The profile's objects, once at least ``want`` of them are listed or the budget runs out."""
    stop = time.monotonic() + budget_s
    while True:
        items = cp.list_profile_objects(
            DomainName=domain, ObjectTypeName=_TYPE, ProfileId=profile, **extra,
        )["Items"]
        if len(items) >= want or time.monotonic() > stop:
            return items
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListProfileObjects refuses an ObjectFilter carrying two Values for its key, while the same
    filter with one value returns only the matching one of a profile's two objects.
    """
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-cp-lpo-")
    cp.create_domain(DomainName=domain, DefaultExpirationDays=7, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException"))

    cp.put_profile_object_type(
        DomainName=domain,
        ObjectTypeName=_TYPE,
        Description="sim2real shipment records",
        AllowProfileCreation=True,
        Fields={
            "mail": {"Source": "_source.mail", "Target": "_profile.EmailAddress",
                     "ContentType": "EMAIL_ADDRESS"},
            "tracking": {"Source": "_source.tracking", "Target": "_profile.Attributes.tracking",
                         "ContentType": "STRING"},
        },
        Keys={
            "shipEmail": [{"StandardIdentifiers": ["PROFILE"], "FieldNames": ["mail"]}],
            "trackingKey": [{"StandardIdentifiers": ["UNIQUE"], "FieldNames": ["tracking"]}],
        },
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_drop(
        lambda: cp.delete_profile_object_type(DomainName=domain, ObjectTypeName=_TYPE),
        "ResourceNotFoundException",
    ))

    email = f"{domain}@example.com"
    tracking, other = "TRK-4471-A", "TRK-4471-B"
    stored = cp.put_profile_object(
        DomainName=domain, ObjectTypeName=_TYPE,
        Object=json.dumps({"mail": email, "tracking": tracking}),
    )["ProfileObjectUniqueKey"]
    profile = _profile_for(cp, domain, email, min(90.0, ctx.time_left() / 4))
    sibling = cp.put_profile_object(
        DomainName=domain, ObjectTypeName=_TYPE,
        Object=json.dumps({"mail": email, "tracking": other}),
    )["ProfileObjectUniqueKey"]
    assert sibling != stored, f"two objects with distinct trackingKey values shared the key {stored!r}"

    unfiltered = _listed(cp, domain, profile, 2, min(60.0, ctx.time_left() / 4))
    keys = sorted(i["ProfileObjectUniqueKey"] for i in unfiltered)
    assert keys == sorted([stored, sibling]), (
        f"the profile lists {keys!r} with no filter, expected both stored objects"
    )

    found = _listed(cp, domain, profile, 1, min(60.0, ctx.time_left() / 4),
                    ObjectFilter={"KeyName": "trackingKey", "Values": [tracking]})
    assert [i["ProfileObjectUniqueKey"] for i in found] == [stored], (
        f"filtering on trackingKey={tracking!r} returned {found!r}, expected only that object"
    )
    assert json.loads(found[0]["Object"]) == {"mail": email, "tracking": tracking}, (
        f"the listed object body was {found[0]['Object']!r}"
    )

    got = _refusal(lambda: cp.list_profile_objects(
        DomainName=domain, ObjectTypeName=_TYPE, ProfileId=profile,
        ObjectFilter={"KeyName": "trackingKey", "Values": [tracking, other]},
    ))
    assert got == ("BadRequestException", "Expected 1 values for key name trackingKey but got 2"), (
        f"a trackingKey filter with two values answered {got!r}"
    )

    after = cp.list_profile_objects(DomainName=domain, ObjectTypeName=_TYPE, ProfileId=profile)
    keys = sorted(i["ProfileObjectUniqueKey"] for i in after["Items"])
    assert keys == sorted([stored, sibling]), (
        f"after the refused filter the profile lists {keys!r}, expected both stored objects"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
