"""list-billing-groups-prefix-pages-concatenate-to-full-list."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-billing-groups-prefix-pages-concatenate-to-full-list"
GROUP = "pagination"
SERVICES = ["iot"]


def _drop_billing_group(iot, name: str):
    def undo() -> None:
        try:
            iot.delete_billing_group(billingGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _pages(iot, prefix: str, size: int | None) -> list[list[tuple[str, str]]]:
    """(name, arn) pairs on each ListBillingGroups page under ``prefix``."""
    out, token = [], None
    for _ in range(20):
        kwargs = {"namePrefixFilter": prefix}
        if size:
            kwargs["maxResults"] = size
        if token:
            kwargs["nextToken"] = token
        page = iot.list_billing_groups(**kwargs)
        out.append([(g["groupName"], g["groupArn"]) for g in page["billingGroups"]])
        token = page.get("nextToken")
        if not token:
            return out
    raise AssertionError(f"ListBillingGroups still paging after 20 pages: {out!r}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListBillingGroups under a name prefix, paged two at a time, concatenates to exactly the
    unpaged list: each group once with its ARN, none repeated or dropped across page boundaries.
    """
    iot = ctx.client("iot")
    prefix = ctx.unique_name("sim2real-bgpage-")
    made = {}
    for suffix in ("a", "b", "c", "d", "e"):
        name = f"{prefix}-{suffix}"
        resp = iot.create_billing_group(
            billingGroupName=name,
            tags=[{"Key": "sim2real", "Value": "billing-group-paging"}],
        )
        ctx.on_cleanup(_drop_billing_group(iot, name))
        made[name] = resp["billingGroupArn"]

    want = sorted(made.items())
    deadline = time.monotonic() + 60
    while True:
        full = [g for page in _pages(iot, prefix, None) for g in page]
        if sorted(full) == want or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert sorted(full) == want, f"the unpaged prefix list is {sorted(full)!r}, expected {want!r}"

    pages = _pages(iot, prefix, 2)
    sizes = [len(p) for p in pages]
    assert all(s <= 2 for s in sizes), f"maxResults=2 returned page sizes {sizes!r}"
    flat = [g for page in pages for g in page]
    assert len(flat) == len(set(flat)), f"a billing group appeared on two pages: {pages!r}"
    assert sorted(flat) == want, f"pages concatenate to {sorted(flat)!r}, expected {want!r}"
    assert sum(1 for s in sizes if s) >= 3, (
        f"five groups at two per page need at least three non-empty pages, got sizes {sizes!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
