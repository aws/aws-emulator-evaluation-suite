"""list-stream-groups-pages-return-each-group-exactly-once."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-stream-groups-pages-return-each-group-exactly-once"
GROUP = "pagination"
SERVICES = ["gameliftstreams"]

_PAGE_CAP = 60


def _assert_group_ids(ctx, made):
    """The new group's Id is an sg- resource id and its Arn is streamgroup/<Id> in this account."""
    assert re.fullmatch(r"sg-[A-Za-z0-9]+", made["Id"]), (
        f"CreateStreamGroup Id of length {len(made['Id'])} is not an sg- resource id"
    )
    arn_shape = (
        rf"arn:aws:gameliftstreams:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
        rf":streamgroup/{re.escape(made['Id'])}"
    )
    assert re.fullmatch(arn_shape, made["Arn"]), (
        "CreateStreamGroup Arn is not streamgroup/<Id> in this Region and account"
    )


def _remove(gls, arn):
    try:
        gls.delete_stream_group(Identifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _await_active(gls, arn, budget_s=900.0):
    """Poll GetStreamGroup until the group settles, and require ACTIVE."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = gls.get_stream_group(Identifier=arn)
        if seen["Status"] not in ("ACTIVATING", "UPDATING_LOCATIONS"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"group still {seen['Status']!r} after {budget_s}s")
        time.sleep(2)
    assert seen["Status"] == "ACTIVE", (
        f"group settled at {seen['Status']!r} ({seen.get('StatusReason')!r}), not ACTIVE"
    )


def _walk(gls):
    """Every page of ListStreamGroups at one item per page, as a list of item-id lists."""
    pages, token = [], None
    for _ in range(_PAGE_CAP):
        kwargs = {"MaxResults": 1}
        if token:
            kwargs["NextToken"] = token
        page = gls.list_stream_groups(**kwargs)
        pages.append([item["Id"] for item in page["Items"]])
        token = page.get("NextToken")
        if not token:
            return pages
    raise AssertionError(f"ListStreamGroups still returned a NextToken after {_PAGE_CAP} pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Following NextToken at MaxResults=1 visits each stream group on exactly one page of at most
    one item, and the walk ends on a page with no NextToken.
    """
    gls = ctx.client("gameliftstreams")

    own = []
    for label in ("first", "second"):
        made = gls.create_stream_group(
            Description=ctx.unique_name(f"sim2real-pg-{label}-"),
            StreamClass="gen6n_small",
            LocationConfigurations=[
                {"LocationName": ctx.region, "AlwaysOnCapacity": 0, "MaximumCapacity": 0}
            ],
            Tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(lambda arn=made["Arn"]: _remove(gls, arn))
        _assert_group_ids(ctx, made)
        own.append(made["Id"])
        _await_active(gls, made["Arn"])

    pages = _walk(gls)
    oversized = [len(p) for p in pages if len(p) > 1]
    assert not oversized, f"MaxResults=1 pages held these item counts: {oversized!r}"
    flat = [gid for page in pages for gid in page]
    for gid in own:
        hits = flat.count(gid)
        assert hits == 1, f"a created group appeared on {hits} pages across {len(pages)}, not 1"
    assert len(pages) >= len(own), (
        f"{len(own)} groups at one per page came back on only {len(pages)} page(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
