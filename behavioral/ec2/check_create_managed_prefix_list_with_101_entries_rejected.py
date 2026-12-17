"""create-managed-prefix-list-with-101-entries-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-managed-prefix-list-with-101-entries-rejected"
GROUP = "request-limits"
SERVICES = ["ec2"]

_NOT_FOUND = "InvalidPrefixListID.NotFound"


def _cidrs(count: int) -> list[str]:
    """``count`` distinct /24 blocks inside 10.64.0.0/16."""
    return [f"10.64.{i}.0/24" for i in range(count)]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, not refused: {answer!r}")


def _lists_named(ec2, name: str) -> list[dict]:
    pages = ec2.get_paginator("describe_managed_prefix_lists").paginate(
        Filters=[{"Name": "prefix-list-name", "Values": [name]}]
    )
    return [pl for page in pages for pl in page["PrefixLists"]]


def _settled_state(ec2, pl_id: str, budget_s: float = 120.0) -> str:
    """Poll the list until it leaves its in-progress state; return that state."""
    deadline = time.monotonic() + budget_s
    state = ""
    while time.monotonic() < deadline:
        found = ec2.describe_managed_prefix_lists(PrefixListIds=[pl_id])["PrefixLists"]
        state = found[0]["State"] if found else "missing"
        if not state.endswith("-in-progress"):
            return state
        time.sleep(2)
    raise AssertionError(f"prefix list still {state!r} after {budget_s}s")


def _delete_list(ec2, pl_id: str) -> None:
    """Delete once the create has settled, then wait until the list is gone."""
    try:
        _settled_state(ec2, pl_id)
        ec2.delete_managed_prefix_list(PrefixListId=pl_id)
        _settled_state(ec2, pl_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _NOT_FOUND:
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateManagedPrefixList takes at most 100 entries in one request: 101 entries are refused
    with InvalidParameterValue and create nothing, while exactly 100 create a list holding them all.
    """
    ec2 = ctx.client("ec2")
    over_name = ctx.unique_name("sim2real-behav-pl-over-")
    at_name = ctx.unique_name("sim2real-behav-pl-at-")

    def tagged(name: str) -> list[dict]:
        return [{"ResourceType": "prefix-list",
                 "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}]

    over = _cidrs(101)
    code, message = _refusal(lambda: ec2.create_managed_prefix_list(
        PrefixListName=over_name, AddressFamily="IPv4", MaxEntries=len(over),
        Entries=[{"Cidr": c} for c in over], TagSpecifications=tagged(over_name),
    ))
    assert (code, message) == (
        "InvalidParameterValue",
        "The number of entries per request cannot exceeds limit (100).",
    ), f"101 entries were refused as {code!r}: {message!r}"
    leaked = _lists_named(ec2, over_name)
    for pl in leaked:
        ctx.on_cleanup(lambda pl_id=pl["PrefixListId"]: _delete_list(ec2, pl_id))
    assert leaked == [], f"the refused request still created {len(leaked)} prefix list(s)"

    at = _cidrs(100)
    created = ec2.create_managed_prefix_list(
        PrefixListName=at_name, AddressFamily="IPv4", MaxEntries=len(at),
        Entries=[{"Cidr": c} for c in at], TagSpecifications=tagged(at_name),
    )["PrefixList"]
    pl_id = created["PrefixListId"]
    ctx.on_cleanup(lambda: _delete_list(ec2, pl_id))
    assert re.fullmatch(r"pl-[0-9a-f]{8,17}", pl_id), (
        f"the created prefix list id is not of the pl- form ({len(pl_id)} characters)"
    )

    state = _settled_state(ec2, pl_id)
    assert state == "create-complete", f"the 100-entry list settled as {state!r}"
    pages = ec2.get_paginator("get_managed_prefix_list_entries").paginate(PrefixListId=pl_id)
    stored = [e["Cidr"] for page in pages for e in page["Entries"]]
    assert sorted(stored) == sorted(at), (
        f"the list holds {len(stored)} entries; missing {sorted(set(at) - set(stored))!r}, "
        f"unexpected {sorted(set(stored) - set(at))!r}"
    )
    named = _lists_named(ec2, at_name)
    assert [(pl["PrefixListId"], pl["MaxEntries"]) for pl in named] == [(pl_id, 100)], (
        f"listing by name returned {[(pl['PrefixListId'], pl['MaxEntries']) for pl in named]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
