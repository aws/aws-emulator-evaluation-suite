"""list-managed-notification-configurations-pages-concatenate-to-unpaged-list."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "list-managed-notification-configurations-pages-concatenate-to-unpaged-list"
GROUP = "pagination"
SERVICES = ["notifications"]

PAGE_SIZE = 2


def _collect(notif, deadline, **query):
    """Every page of ListManagedNotificationConfigurations for ``query``, following nextToken."""
    pages, token = [], None
    while True:
        args = dict(query)
        if token:
            args["nextToken"] = token
        resp = notif.list_managed_notification_configurations(**args)
        pages.append(resp["managedNotificationConfigurations"])
        token = resp.get("nextToken")
        if not token:
            return pages
        assert time.monotonic() < deadline, (
            f"paging had not ended after {len(pages)} pages; last token length {len(token)}"
        )


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Managed notification configurations read two at a time hold the same entries as one large
    read, none twice, so a customer paging with nextToken neither loses nor repeats an entry.
    """
    # The User Notifications control plane is served from us-east-1 only.
    notif = ctx.client("notifications", region="us-east-1")
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(30.0, left - 60.0)

    whole = [e for page in _collect(notif, deadline, maxResults=100) for e in page]
    by_arn = {e["arn"]: e for e in whole}
    assert len(by_arn) == len(whole), (
        f"the unpaged read held {len(whole)} entries but {len(by_arn)} distinct ARNs"
    )
    assert len(whole) > PAGE_SIZE, (
        f"the unpaged read held {len(whole)} entries; paging by {PAGE_SIZE} needs more than that"
    )

    pages = _collect(notif, deadline, maxResults=PAGE_SIZE)
    sizes = [len(p) for p in pages]
    assert len(pages) >= 2, f"paging by {PAGE_SIZE} over {len(whole)} entries gave pages {sizes!r}"
    assert all(s <= PAGE_SIZE for s in sizes), (
        f"a page exceeded maxResults={PAGE_SIZE}: page sizes {sizes!r}"
    )
    paged = [e for page in pages for e in page]
    paged_arns = [e["arn"] for e in paged]
    repeated = sorted({a for a in paged_arns if paged_arns.count(a) > 1})
    assert not repeated, f"{len(repeated)} entries appeared on more than one page: {repeated!r}"
    missing = sorted(set(by_arn) - set(paged_arns))
    extra = sorted(set(paged_arns) - set(by_arn))
    assert not missing and not extra, (
        f"paged read lost {missing!r} and added {extra!r} against the unpaged read"
    )

    for entry in paged:
        twin = by_arn[entry["arn"]]
        for field in ("name", "description"):
            assert entry[field] == twin[field], (
                f"{field} of a paged entry was {entry[field]!r}, the unpaged read had {twin[field]!r}"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
