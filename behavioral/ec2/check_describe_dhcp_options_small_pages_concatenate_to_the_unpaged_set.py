"""describe-dhcp-options-small-pages-concatenate-to-the-unpaged-set."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-dhcp-options-small-pages-concatenate-to-the-unpaged-set"
GROUP = "pagination"
SERVICES = ["ec2"]

_SETS = 7
_PAGE = 5


def _drop_set(ec2, set_id):
    """Delete one DHCP options set; only its own not-found code means it is already gone."""
    try:
        ec2.delete_dhcp_options(DhcpOptionsId=set_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidDhcpOptionsID.NotFound":
            raise


def _refused(fn):
    """(code, message) of the refusal ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _walk(ec2, filters, page_size=None):
    """Every page DescribeDhcpOptions returns for ``filters``, following NextToken to the end."""
    pages, token = [], None
    for _ in range(30):
        kwargs = {"Filters": filters}
        if page_size is not None:
            kwargs["MaxResults"] = page_size
        if token:
            kwargs["NextToken"] = token
        resp = ec2.describe_dhcp_options(**kwargs)
        pages.append([d["DhcpOptionsId"] for d in resp["DhcpOptions"]])
        token = resp.get("NextToken")
        if not token:
            return pages
    raise AssertionError(f"paging did not end after 30 pages; page sizes {[len(p) for p in pages]!r}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeDhcpOptions paged five at a time yields pages that together hold exactly the sets
    the unpaged call lists, each set once, so a client following NextToken misses nothing.
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-dhcp-page-")
    filters = [{"Name": "tag:sim2real-page", "Values": [marker]}]

    created = []
    for i in range(_SETS):
        resp = ec2.create_dhcp_options(
            DhcpConfigurations=[{"Key": "domain-name", "Values": [f"set{i}.example.com"]}],
            TagSpecifications=[{
                "ResourceType": "dhcp-options",
                "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "sim2real-page", "Value": marker}],
            }],
        )
        set_id = resp["DhcpOptions"]["DhcpOptionsId"]
        ctx.on_cleanup(lambda sid=set_id: _drop_set(ec2, sid))
        assert re.fullmatch(r"dopt-[0-9a-f]{8,17}", set_id), f"unexpected DHCP options id shape {set_id!r}"
        created.append(set_id)
    assert len(set(created)) == _SETS, f"{_SETS} creates returned {len(set(created))} distinct ids"

    # Tag filters converge after create; wait until the unpaged listing shows every set.
    deadline = time.monotonic() + 120
    while True:
        unpaged = [i for page in _walk(ec2, filters) for i in page]
        if set(unpaged) == set(created):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"unpaged listing holds {len(set(unpaged))} of the {_SETS} sets created")
        time.sleep(2)
    assert len(unpaged) == _SETS, f"unpaged listing repeats a set: {len(unpaged)} entries for {_SETS} sets"

    pages = _walk(ec2, filters, page_size=_PAGE)
    sizes = [len(p) for p in pages]
    assert all(n <= _PAGE for n in sizes), f"a page exceeded MaxResults={_PAGE}: page sizes {sizes!r}"
    assert len(pages) >= 2, f"{_SETS} sets at MaxResults={_PAGE} came back in {len(pages)} page(s)"
    paged = [i for page in pages for i in page]
    assert len(paged) == len(set(paged)), f"a set appeared on two pages: page sizes {sizes!r}"
    assert set(paged) == set(unpaged), (
        f"paged walk held {len(set(paged) & set(created))} of {_SETS} sets, "
        f"{len(set(paged) - set(created))} not created by this run"
    )

    victim = created[0]
    ec2.delete_dhcp_options(DhcpOptionsId=victim)
    deadline = time.monotonic() + 120
    while True:
        after = [i for page in _walk(ec2, filters, page_size=_PAGE) for i in page]
        if victim not in after:
            break
        if time.monotonic() > deadline:
            raise AssertionError("a deleted DHCP options set still appears in the paged walk")
        time.sleep(2)
    assert set(after) == set(created[1:]), (
        f"after one delete the paged walk holds {len(set(after))} sets, expected {_SETS - 1}"
    )
    code, message = _refused(lambda: ec2.describe_dhcp_options(DhcpOptionsIds=[victim]))
    assert (code, message) == ("InvalidDhcpOptionID.NotFound", f"The dhcpOption ID '{victim}' does not exist"), (
        f"reading the deleted set by id gave {code!r}: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
