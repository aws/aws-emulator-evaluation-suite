"""db-security-group-pages-at-minimum-size-list-each-own-group-once."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "db-security-group-pages-at-minimum-size-list-each-own-group-once"
GROUP = "security_groups"
SERVICES = ["rds"]

# One more group than the smallest page RDS accepts, so a page of 20 cannot hold them all.
_PAGE = 20
_OWN = _PAGE + 1


def _delete_group(rds, name):
    try:
        rds.delete_db_security_group(DBSecurityGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBSecurityGroupNotFound":
            raise


def _walk(rds, **page_args):
    """Every page DescribeDBSecurityGroups returns, following Marker to the end."""
    pages = []
    marker = None
    for _ in range(25):
        args = dict(page_args)
        if marker:
            args["Marker"] = marker
        resp = rds.describe_db_security_groups(**args)
        pages.append(resp)
        marker = resp.get("Marker")
        if not marker:
            return pages
    raise AssertionError(f"DescribeDBSecurityGroups still returned a Marker after {len(pages)} pages")


def _names(pages):
    return [g["DBSecurityGroupName"] for p in pages for g in p["DBSecurityGroups"]]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Walking DescribeDBSecurityGroups at its 20-record minimum yields full pages and a final page
    without Marker whose concatenation lists every own group exactly once, as the unpaged list does.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBSecurityGroups.html
    """
    rds = ctx.client("rds")
    stem = ctx.unique_name("sim2real-sgpage-")
    own = [f"{stem}-{i:02d}" for i in range(_OWN)]
    for name in own:
        made = rds.create_db_security_group(
            DBSecurityGroupName=name,
            DBSecurityGroupDescription="sim2real paging member",
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["DBSecurityGroup"]
        ctx.on_cleanup(lambda n=name: _delete_group(rds, n))
        assert re.fullmatch(
            rf"arn:aws[a-z-]*:rds:{re.escape(ctx.region)}:{ctx.account}:secgrp:{re.escape(name)}",
            made["DBSecurityGroupArn"],
        ), f"DBSecurityGroupArn has an unexpected shape: {made['DBSecurityGroupArn']!r}"
    wanted = set(own)

    # A group is listed once its create returns; the bounded re-read only tolerates lag.
    left = ctx.time_left()
    deadline = time.monotonic() + min(120.0, left - 60 if left is not None else 120.0)
    while True:
        unpaged = _walk(rds)
        if wanted <= set(_names(unpaged)):
            break
        if time.monotonic() > deadline:
            missing = sorted(wanted - set(_names(unpaged)))
            raise AssertionError(f"the unpaged listing never showed {len(missing)} own group(s)")
        time.sleep(2)

    paged = _walk(rds, MaxRecords=_PAGE)
    sizes = [len(p["DBSecurityGroups"]) for p in paged]
    assert len(paged) >= 2, f"{len(_names(paged))} groups at MaxRecords={_PAGE} came in one page"
    assert all(n == _PAGE for n in sizes[:-1]), f"page sizes before the last were {sizes!r}"
    assert 1 <= sizes[-1] <= _PAGE, f"the last page held {sizes[-1]} groups; page sizes {sizes!r}"
    assert all(p.get("Marker") for p in paged[:-1]), "a page before the last carried no Marker"
    assert "Marker" not in paged[-1], f"the last page still carries Marker {paged[-1].get('Marker')!r}"

    paged_names = _names(paged)
    repeats = sorted({n for n in paged_names if paged_names.count(n) > 1})
    assert repeats == [], f"groups listed on more than one page: {repeats!r}"
    paged_own = sorted(n for n in paged_names if n in wanted)
    assert paged_own == sorted(own), (
        f"the pages list {len(paged_own)} of the {_OWN} own groups: missing "
        f"{sorted(wanted - set(paged_own))!r}"
    )
    unpaged_own = sorted(n for n in _names(unpaged) if n in wanted)
    assert paged_own == unpaged_own, (
        f"paged own groups {paged_own!r} differ from the unpaged ones {unpaged_own!r}"
    )

    by_name = {g["DBSecurityGroupName"]: g for p in paged for g in p["DBSecurityGroups"]}
    for name in own:
        row = by_name[name]
        assert row["DBSecurityGroupDescription"] == "sim2real paging member", (
            f"{name} is described with {row['DBSecurityGroupDescription']!r}"
        )
        assert row["OwnerId"] == ctx.account, (
            f"{name} lists an OwnerId other than the caller's account "
            f"({len(str(row.get('OwnerId')))} characters)"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
