"""managed-prefix-list-client-token-replay-returns-the-original-list."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "managed-prefix-list-client-token-replay-returns-the-original-list"
GROUP = "idempotency"
SERVICES = ["ec2"]

_CIDR = "198.51.100.0/24"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ids_named(ec2, name: str) -> set[str]:
    """Ids of every prefix list carrying ``name``, across all pages."""
    pages = ec2.get_paginator("describe_managed_prefix_lists").paginate(
        Filters=[{"Name": "prefix-list-name", "Values": [name]}]
    )
    return {pl["PrefixListId"] for page in pages for pl in page["PrefixLists"]}


def _until(read, done, what: str, budget_s: float = 60.0):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Repeating CreateManagedPrefixList with the same ClientToken and identical parameters returns
    the list the first call made and creates no second list with that name.

    Reference: https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-idempotency.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-pl-replay-")
    token = ctx.unique_name("sim2real-tok-")
    request = {
        "PrefixListName": name,
        "MaxEntries": 3,
        "AddressFamily": "IPv4",
        "Entries": [{"Cidr": _CIDR, "Description": "documentation range"}],
        "ClientToken": token,
        "TagSpecifications": [
            {"ResourceType": "prefix-list", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
        ],
    }

    first = ec2.create_managed_prefix_list(**request)["PrefixList"]
    first_id = first["PrefixListId"]
    ctx.on_cleanup(_teardown(
        lambda pid=first_id: ec2.delete_managed_prefix_list(PrefixListId=pid),
        "InvalidPrefixListID.NotFound",
    ))
    assert re.fullmatch(r"pl-[0-9a-f]{8,17}", first_id), f"prefix list id {first_id!r} is malformed"

    second = ec2.create_managed_prefix_list(**request)["PrefixList"]
    second_id = second["PrefixListId"]
    if second_id != first_id:
        ctx.on_cleanup(_teardown(
            lambda pid=second_id: ec2.delete_managed_prefix_list(PrefixListId=pid),
            "InvalidPrefixListID.NotFound",
        ))
    assert second_id == first_id, (
        f"the replay returned prefix list {second_id!r}, not the one the first call made"
    )
    assert second["PrefixListName"] == name, (
        f"the replay answered name {second['PrefixListName']!r}, expected {name!r}"
    )
    assert second["MaxEntries"] == 3, f"the replay answered MaxEntries {second['MaxEntries']!r}"
    assert second["AddressFamily"] == "IPv4", (
        f"the replay answered AddressFamily {second['AddressFamily']!r}"
    )

    ids = _until(lambda: _ids_named(ec2, name), lambda got: first_id in got,
                 "the created list visible by name")
    assert ids == {first_id}, f"lists named {name!r} after the replay are {sorted(ids)!r}"

    listed = ec2.describe_managed_prefix_lists(PrefixListIds=[first_id])["PrefixLists"]
    assert [pl["Version"] for pl in listed] == [1], (
        f"the list's version after the replay is {[pl['Version'] for pl in listed]!r}, expected [1]"
    )

    entries = ec2.get_managed_prefix_list_entries(PrefixListId=first_id)["Entries"]
    assert [e["Cidr"] for e in entries] == [_CIDR], (
        f"the list holds entries {entries!r}, expected the one CIDR {_CIDR!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
