"""describe-maintenance-windows-pages-partition-the-listing."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-maintenance-windows-pages-partition-the-listing"
GROUP = "maintenance-windows"
SERVICES = ["ssm"]

_OWN = 12   # more than the smallest page size the operation accepts
_PAGE = 10  # the smallest MaxResults the operation accepts


def _gone_ok(fn) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DoesNotExistException":
            raise


def _walk(ssm, **kwargs) -> list[list[dict]]:
    """Every page of DescribeMaintenanceWindows, following NextToken to its end."""
    pages: list[list[dict]] = []
    while True:
        page = ssm.describe_maintenance_windows(**kwargs)
        pages.append(page["WindowIdentities"])
        token = page.get("NextToken")
        if not token:
            return pages
        assert len(pages) < 200, f"listing still paging after {len(pages)} pages"
        kwargs["NextToken"] = token


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeMaintenanceWindows paged at its smallest page size yields pages no larger than asked,
    whose concatenation holds each of the caller's windows exactly once, as the unpaged listing does.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_DescribeMaintenanceWindows.html
    """
    ssm = ctx.client("ssm")
    prefix = ctx.unique_name("sim2real-mw-pg-")
    own: dict[str, str] = {}
    for i in range(_OWN):
        name = f"{prefix}-{i:02d}"
        wid = ssm.create_maintenance_window(
            Name=name,
            Schedule="rate(7 days)",
            Duration=2,
            Cutoff=0,
            AllowUnassociatedTargets=False,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["WindowId"]
        ctx.on_cleanup(lambda w=wid: _gone_ok(lambda: ssm.delete_maintenance_window(WindowId=w)))
        own[wid] = name

    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left / 3)))
    while True:
        unpaged = [w for page in _walk(ssm) for w in page]
        seen = {w["WindowId"] for w in unpaged} & set(own)
        if seen == set(own):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"unpaged listing shows {len(seen)} of the {_OWN} windows created")
        time.sleep(1.0)
    unpaged_own = [w["WindowId"] for w in unpaged if w["WindowId"] in own]
    assert sorted(unpaged_own) == sorted(own), (
        f"unpaged listing holds the created windows {len(unpaged_own)} times for {_OWN} windows"
    )

    pages = _walk(ssm, MaxResults=_PAGE)
    sizes = [len(p) for p in pages]
    assert all(n <= _PAGE for n in sizes), f"a page exceeded MaxResults={_PAGE}: page sizes {sizes!r}"
    assert len(pages) >= 2, f"{_OWN} windows fit on one page of {_PAGE}: page sizes {sizes!r}"
    assert all(n > 0 for n in sizes[:-1]), f"an empty page came before the last: page sizes {sizes!r}"
    paged_own = [w["WindowId"] for p in pages for w in p if w["WindowId"] in own]
    assert len(paged_own) == len(set(paged_own)), (
        f"a created window appeared on more than one page: {len(paged_own)} hits for "
        f"{len(set(paged_own))} distinct windows"
    )
    assert set(paged_own) == set(own), (
        f"paged listing holds {len(set(paged_own))} of the {_OWN} created windows"
    )
    by_id = {w["WindowId"]: w for p in pages for w in p if w["WindowId"] in own}
    wrong = {wid: by_id[wid]["Name"] for wid, name in own.items() if by_id[wid]["Name"] != name}
    assert not wrong, f"paged items carry names other than the ones created: {wrong!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
