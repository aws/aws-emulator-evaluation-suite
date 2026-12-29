"""create-user-address-locality-over-length-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-user-address-locality-over-length-rejected"
GROUP = "validation"
SERVICES = ["identitystore", "sso-admin"]

_LOCALITY_MAX = 1024


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _gone_ok(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise
    return run_undo


def _own_identity_store(ctx):
    """Create this check's own Identity Center instance and return its identity store id."""
    sso = ctx.client("sso-admin")
    name = ctx.unique_name("sim2real-idc-")
    for attempt in range(8):
        try:
            arn = sso.create_instance(
                Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}]
            )["InstanceArn"]
            break
        except ClientError as exc:
            # An earlier instance of this account that is still deleting holds the one slot.
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    ctx.on_cleanup(lambda a=arn: _drop_instance(sso, a))
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(10.0, min(120.0, left - 60)))
    while True:
        mine = [i for i in sso.list_instances()["Instances"] if i["InstanceArn"] == arn]
        if mine and mine[0].get("Status") == "ACTIVE" and mine[0].get("IdentityStoreId"):
            return mine[0]["IdentityStoreId"]
        if time.monotonic() > deadline:
            raise AssertionError(f"own instance never became ACTIVE; last listing {mine!r}")
        time.sleep(2)


def _drop_instance(sso, arn):
    """Delete the instance and wait until it no longer lists or a read shows it deleting."""
    try:
        sso.delete_instance(InstanceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 40
    while True:
        mine = [i for i in sso.list_instances()["Instances"] if i["InstanceArn"] == arn]
        if not mine:
            return
        if time.monotonic() > deadline:
            if mine[0].get("Status") == "DELETE_IN_PROGRESS":
                return
            raise AssertionError(f"own instance still listed 40 s after delete: {mine!r}")
        time.sleep(2)


@tags(
    "axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
    "plane:control", "resource:account-singleton:identity-center-instance",
)
def run(ctx) -> None:
    """CreateUser refuses an address Locality one character over 1024 and creates no user, and the
    same request with a 1024-character Locality succeeds and reads back unchanged."""
    store_id = _own_identity_store(ctx)
    ids = ctx.client("identitystore")
    user_name = ctx.unique_name("sim2real-loc-")
    at_limit = ("Anytown-" * (_LOCALITY_MAX // 8 + 1))[:_LOCALITY_MAX]
    over_limit = at_limit + "x"

    def create(locality):
        return ids.create_user(
            IdentityStoreId=store_id, UserName=user_name, DisplayName="Jane Doe",
            Name={"GivenName": "Jane", "FamilyName": "Doe"},
            Addresses=[{"StreetAddress": "123 Any Street", "Locality": locality}],
        )

    got = _refusal(lambda: create(over_limit))
    want = (
        "ValidationException",
        "addresses.locality: The attribute value of addresses.locality is larger than max size "
        f"{_LOCALITY_MAX}.",
    )
    assert got == want, (
        f"a {len(over_limit)}-character Locality answered {got!r}, expected {want!r}"
    )

    lookup = {"UniqueAttribute": {"AttributePath": "userName", "AttributeValue": user_name}}
    absent = _refusal(lambda: ids.get_user_id(IdentityStoreId=store_id, AlternateIdentifier=lookup))
    assert absent == ("ResourceNotFoundException", "USER not found."), (
        f"after the refusal, looking the user name up answered {absent!r}"
    )

    user_id = create(at_limit)["UserId"]
    ctx.on_cleanup(_gone_ok(
        lambda u=user_id: ids.delete_user(IdentityStoreId=store_id, UserId=u),
        "ResourceNotFoundException",
    ))
    addresses = ids.describe_user(IdentityStoreId=store_id, UserId=user_id).get("Addresses")
    assert isinstance(addresses, list) and len(addresses) == 1, (
        f"the user read back with Addresses {addresses!r}, expected exactly one"
    )
    stored = addresses[0].get("Locality")
    assert stored == at_limit, (
        f"the {_LOCALITY_MAX}-character Locality read back with length "
        f"{len(stored) if isinstance(stored, str) else stored!r}"
    )
    found = ids.get_user_id(IdentityStoreId=store_id, AlternateIdentifier=lookup)["UserId"]
    assert found == user_id, "the user name resolved to a different user than the one created"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
