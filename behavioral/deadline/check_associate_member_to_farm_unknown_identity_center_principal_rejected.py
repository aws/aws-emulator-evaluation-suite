"""associate-member-to-farm-unknown-identity-center-principal-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-member-to-farm-unknown-identity-center-principal-rejected"
GROUP = "membership"
SERVICES = ["deadline"]

# Well-formed IAM Identity Center ids that name no identity store or user.
_STORE = "d-0000000000"
_USER = "00000000-0000-4000-8000-0000000000a1"
_NO_FARM = "farm-" + "0" * 32
_LABEL = {"sim2real": "associate-member-to-farm"}


def _refusal(fn) -> tuple[int, str, str]:
    """Status, code and message of the refusal ``fn`` raises; a success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _undo(fn, *gone: str):
    def runner() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return runner


def _member_ids(dl, farm_id: str) -> list[str]:
    ids: list[str] = []
    for page in dl.get_paginator("list_farm_members").paginate(farmId=farm_id):
        ids.extend(m["principalId"] for m in page["members"])
    return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Assigning a farm membership to an Identity Center user that does not exist is refused as not
    found, naming the principal rather than the farm, and the farm's member list stays without it.
    """
    dl = ctx.client("deadline")
    name = ctx.unique_name("sim2real-farm-")
    farm_id = dl.create_farm(displayName=name, tags=_LABEL)["farmId"]
    ctx.on_cleanup(_undo(lambda f=farm_id: dl.delete_farm(farmId=f), "ResourceNotFoundException"))
    assert re.fullmatch(r"farm-[0-9a-f]{32}", farm_id), f"CreateFarm returned a malformed id: {farm_id!r}"

    farm = dl.get_farm(farmId=farm_id)
    assert farm["displayName"] == name, f"GetFarm displayName is {farm['displayName']!r}, expected {name!r}"
    assert _USER not in _member_ids(dl, farm_id), "a fresh farm already lists the principal as a member"

    got = _refusal(lambda: dl.associate_member_to_farm(
        farmId=farm_id, principalId=_USER, principalType="USER",
        identityStoreId=_STORE, membershipLevel="CONTRIBUTOR",
    ))
    assert got == (404, "ResourceNotFoundException", "Principal ID or Identity Store ID not found."), (
        f"associating an unknown principal with the farm answered {got!r}"
    )

    assert _USER not in _member_ids(dl, farm_id), "the refused principal appears among the farm members"

    # The same call against a farm id that was never created is refused for the farm instead.
    missing = _refusal(lambda: dl.associate_member_to_farm(
        farmId=_NO_FARM, principalId=_USER, principalType="USER",
        identityStoreId=_STORE, membershipLevel="CONTRIBUTOR",
    ))
    assert missing == (
        404, "ResourceNotFoundException", f"Resource of type farm with id {_NO_FARM} does not exist.",
    ), f"associating with a farm that does not exist answered {missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
