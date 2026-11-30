"""list-retained-messages-pages-return-each-topic-once."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "list-retained-messages-pages-return-each-topic-once"
GROUP = "retained-message-listing"
SERVICES = ["iot-data"]

PAGE_SIZE = 2


def _walk(iot_data) -> list[list[str]]:
    """The topics of each page, in page order, from the first page to the one with no token."""
    pages: list[list[str]] = []
    token = None
    while True:
        kwargs = {"maxResults": PAGE_SIZE}
        if token:
            kwargs["nextToken"] = token
        page = iot_data.list_retained_messages(**kwargs)
        pages.append([e["topic"] for e in page.get("retainedTopics", [])])
        token = page.get("nextToken")
        if not token:
            return pages
        if len(pages) >= 60:
            raise AssertionError(f"the listing was still issuing tokens after {len(pages)} pages")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Following nextToken with maxResults=2 walks every retained topic exactly once: no page
    exceeds two entries, none of five fresh topics is lost or repeated, and the last page has none.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_iotdata_ListRetainedMessages.html
    """
    iot_data = ctx.client("iot-data")
    base = ctx.unique_name("sim2real-iotdata-walk-")
    mine = [f"{base}/n{i}" for i in range(5)]
    for topic in mine:
        iot_data.publish(topic=topic, payload=topic.encode(), retain=True, qos=0)
        ctx.on_cleanup(lambda t=topic: iot_data.publish(topic=t, payload=b"", retain=True))

    deadline = time.monotonic() + 45
    while True:
        pages = _walk(iot_data)
        flat = [t for p in pages for t in p]
        if set(mine) <= set(flat):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after 45s a full walk still lacked {sorted(set(mine) - set(flat))!r}"
            )
        time.sleep(1.5)

    oversize = [len(p) for p in pages if len(p) > PAGE_SIZE]
    assert not oversize, f"maxResults={PAGE_SIZE} but pages held {oversize!r} entries"
    assert len(pages) >= 3, (
        f"five topics at two per page need at least three pages, the walk took {len(pages)}"
    )
    assert all(pages[:-1]), (
        f"a page that carried a nextToken came back empty; page sizes {[len(p) for p in pages]!r}"
    )
    repeated = sorted({t for t in flat if flat.count(t) > 1})
    assert not repeated, f"the walk returned these topics on more than one page: {repeated!r}"
    counts = {t: flat.count(t) for t in mine}
    assert counts == {t: 1 for t in mine}, f"each fresh topic should appear once, got {counts!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
