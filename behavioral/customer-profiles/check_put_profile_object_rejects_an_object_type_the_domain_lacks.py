"""put-profile-object-rejects-an-object-type-the-domain-lacks."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-profile-object-rejects-an-object-type-the-domain-lacks"
GROUP = "profile-objects"
SERVICES = ["customer-profiles"]

_TYPE = "Shipments"


def _refusal(call):
    """(code, message) of the error ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused, but it returned {answer!r}")


def _teardown(undo, *gone_codes):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _profiles_for(cp, domain, account_number):
    return cp.search_profiles(DomainName=domain, KeyName="_account", Values=[account_number])["Items"]


def _wait_for(read, done, what, budget_s=60.0):
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s}s; last read {seen!r}")
        time.sleep(2)


def _put_once_type_visible(cp, domain, body):
    """PutProfileObject, retried only while the just-defined type is not yet visible to it."""
    for attempt in range(8):
        try:
            return cp.put_profile_object(DomainName=domain, ObjectTypeName=_TYPE, Object=body)["ProfileObjectUniqueKey"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        time.sleep(min(2 * 2**attempt, 8))
    return cp.put_profile_object(DomainName=domain, ObjectTypeName=_TYPE, Object=body)["ProfileObjectUniqueKey"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutProfileObject naming an object type the domain has not defined is refused as not found and
    creates no profile; once the type is defined, the identical object lands on a profile.
    """
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-cp-objtype-")
    account_number = ctx.unique_name("sim2real-ship-")
    body = json.dumps({"customer": account_number, "parcel": "P-100", "carrier": "ground"})

    cp.create_domain(DomainName=domain, DefaultExpirationDays=2, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException"))

    got = _refusal(lambda: cp.put_profile_object(DomainName=domain, ObjectTypeName=_TYPE, Object=body))
    assert got == ("ResourceNotFoundException", f"The ObjectTypeName {_TYPE} is not found in the domain"), (
        f"putting an object of an undefined type answered {got!r}"
    )

    cp.put_profile_object_type(
        DomainName=domain,
        ObjectTypeName=_TYPE,
        Description="parcel shipments keyed by customer",
        AllowProfileCreation=True,
        Fields={
            "customer": {"Source": "_source.customer", "Target": "_profile.AccountNumber", "ContentType": "STRING"},
            "parcel": {"Source": "_source.parcel", "Target": "_profile.Attributes.parcel", "ContentType": "STRING"},
        },
        Keys={
            "byCustomer": [{"StandardIdentifiers": ["PROFILE"], "FieldNames": ["customer"]}],
            "byParcel": [{"StandardIdentifiers": ["UNIQUE"], "FieldNames": ["parcel"]}],
        },
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _teardown(
            lambda: cp.delete_profile_object_type(DomainName=domain, ObjectTypeName=_TYPE),
            "ResourceNotFoundException",
        )
    )

    key = _put_once_type_visible(cp, domain, body)
    assert key, f"the accepted object came back with no unique key: {key!r}"

    profiles = _wait_for(lambda: _profiles_for(cp, domain, account_number), bool, "the profile for the object")
    assert len(profiles) == 1, f"the account number is held by {len(profiles)} profiles, not exactly one"
    profile_id = profiles[0]["ProfileId"]
    stored = cp.list_profile_objects(DomainName=domain, ObjectTypeName=_TYPE, ProfileId=profile_id)["Items"]
    assert [o["ProfileObjectUniqueKey"] for o in stored] == [key], (
        f"the profile holds objects {[o.get('ProfileObjectUniqueKey') for o in stored]!r}, not exactly the one put"
    )
    assert json.loads(stored[0]["Object"])["parcel"] == "P-100", (
        f"the stored object reads back as {stored[0]['Object']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
