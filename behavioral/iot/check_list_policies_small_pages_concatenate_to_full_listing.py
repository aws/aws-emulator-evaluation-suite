"""list-policies-small-pages-concatenate-to-full-listing."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-policies-small-pages-concatenate-to-full-listing"
GROUP = "pagination"
SERVICES = ["iot"]

_PAGE_SIZE = 2
_MAX_PAGES = 200


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _walk(iot, page_size: int | None) -> tuple[list[str], int]:
    """Every policy name ListPolicies returns, following nextMarker; also the page count."""
    names: list[str] = []
    marker = None
    pages = 0
    while True:
        kwargs = {}
        if page_size is not None:
            kwargs["pageSize"] = page_size
        if marker:
            kwargs["marker"] = marker
        page = iot.list_policies(**kwargs)
        pages += 1
        if page_size is not None:
            assert len(page["policies"]) <= page_size, (
                f"a page asked for {page_size} policies held {len(page['policies'])}"
            )
        names.extend(p["policyName"] for p in page["policies"])
        marker = page.get("nextMarker")
        if not marker:
            return names, pages
        assert pages < _MAX_PAGES, f"ListPolicies still returned a nextMarker after {pages} pages"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListPolicies read two at a time through nextMarker yields the policies of one unpaged read,
    in the same order and with none repeated, so a paging client sees the whole set exactly once.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_ListPolicies.html
    """
    iot = ctx.client("iot")
    prefix = ctx.unique_name("sim2real-pgpol-")
    own = [f"{prefix}-{i}" for i in range(5)]
    for name in own:
        doc = {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": "iot:Publish",
                "Resource": f"arn:aws:iot:{ctx.region}:{ctx.account}:topic/{name}",
            }],
        }
        iot.create_policy(
            policyName=name,
            policyDocument=json.dumps(doc),
            tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(_teardown(lambda n=name: iot.delete_policy(policyName=n),
                                 "ResourceNotFoundException"))

    deadline = time.monotonic() + 60
    while True:
        unpaged, _ = _walk(iot, None)
        paged, pages = _walk(iot, _PAGE_SIZE)
        if set(own) <= set(unpaged) and set(own) <= set(paged):
            break
        assert time.monotonic() < deadline, (
            f"after 60 s the unpaged listing held {sorted(set(own) & set(unpaged))!r} and the "
            f"paged walk {sorted(set(own) & set(paged))!r} of {own!r}"
        )
        time.sleep(2)

    own_paged = [n for n in paged if n in own]
    own_unpaged = [n for n in unpaged if n in own]

    assert pages >= 3, f"{len(own)} policies at pageSize {_PAGE_SIZE} came back in {pages} page(s)"
    assert len(own_paged) == len(set(own_paged)), (
        f"a policy appeared on more than one page: {own_paged!r}"
    )
    assert sorted(own_paged) == sorted(own), (
        f"paging returned {sorted(own_paged)!r}, expected every created policy {sorted(own)!r}"
    )
    assert own_paged == own_unpaged, (
        f"paged order {own_paged!r} differs from the unpaged order {own_unpaged!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
