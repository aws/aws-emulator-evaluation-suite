"""describe-managed-prefix-lists-single-item-pages-concatenate-to-the-unpaged-list."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-managed-prefix-lists-single-item-pages-concatenate-to-the-unpaged-list"
GROUP = "pagination"
SERVICES = ["ec2"]

_PL_ID = re.compile(r"pl-[0-9a-f]{8,17}")
_LISTS = 3


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_state(ec2, pl_id: str, want: str, budget_s: float = 120.0) -> None:
    """Poll the prefix list until its state is ``want``; raises on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        state = ec2.describe_managed_prefix_lists(PrefixListIds=[pl_id])["PrefixLists"][0]["State"]
        if state == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"prefix list stayed {state!r}, never {want!r}")
        time.sleep(1.0)


def _paged(ec2, filters: list, page_size: int | None) -> tuple:
    """(ids in page order, page sizes) of every page for ``filters``."""
    ids, sizes, token = [], [], None
    for _ in range(50):
        kwargs = {"Filters": filters}
        if page_size is not None:
            kwargs["MaxResults"] = page_size
        if token:
            kwargs["NextToken"] = token
        page = ec2.describe_managed_prefix_lists(**kwargs)
        batch = [p["PrefixListId"] for p in page["PrefixLists"]]
        ids.extend(batch)
        sizes.append(len(batch))
        token = page.get("NextToken")
        if not token:
            return ids, sizes
    raise AssertionError(f"paging did not end after 50 pages; {len(ids)} ids so far")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeManagedPrefixLists paged one item at a time yields pages of at most one list whose
    concatenation holds each created list exactly once and equals the unpaged answer.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeManagedPrefixLists.html
    """
    ec2 = ctx.client("ec2")
    scenario = ctx.unique_name("sim2real-plpage-")

    created = []
    for i in range(_LISTS):
        name = f"{scenario}-{i}"
        pl = ec2.create_managed_prefix_list(
            PrefixListName=name,
            AddressFamily="IPv4",
            MaxEntries=1,
            Entries=[{"Cidr": f"198.51.100.{i * 16}/28", "Description": "documentation range"}],
            TagSpecifications=[{"ResourceType": "prefix-list", "Tags": [{"Key": "sim2real", "Value": scenario}]}],
        )["PrefixList"]
        pl_id = pl["PrefixListId"]
        ctx.on_cleanup(_teardown(lambda i=pl_id: ec2.delete_managed_prefix_list(PrefixListId=i),
                                 "InvalidPrefixListID.NotFound"))
        assert _PL_ID.fullmatch(pl_id), f"prefix list id has an unexpected shape: {pl_id!r}"
        assert pl["PrefixListName"] == name, f"create returned name {pl['PrefixListName']!r}, sent {name!r}"
        created.append(pl_id)
    for pl_id in created:
        _wait_state(ec2, pl_id, "create-complete")

    filters = [
        {"Name": "owner-id", "Values": [ctx.account]},
        {"Name": "prefix-list-name", "Values": [f"{scenario}-{i}" for i in range(_LISTS)]},
    ]
    unpaged, _ = _paged(ec2, filters, None)
    assert sorted(unpaged) == sorted(created), (
        f"the unpaged filtered list holds {len(unpaged)} ids, {len(set(unpaged) & set(created))} of the {_LISTS} created"
    )

    paged, sizes = _paged(ec2, filters, 1)
    assert all(n <= 1 for n in sizes), f"pages with MaxResults=1 had sizes {sizes!r}"
    assert len(paged) == len(set(paged)), f"a prefix list appeared on two pages: page sizes {sizes!r}"
    assert sorted(paged) == sorted(unpaged), (
        f"the pages hold {len(paged)} ids, {len(set(paged) & set(created))} created ones; the unpaged list held {len(unpaged)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
