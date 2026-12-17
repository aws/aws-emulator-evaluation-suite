"""describe-dhcp-options-unissued-next-token-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-dhcp-options-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["ec2"]

_SETS = 6
_PAGE = 5
_FORGED = "c2ltMnJlYWwtbmV2ZXItaXNzdWVkLXRva2Vu"


def _remove(ec2, set_id):
    """Delete one DHCP options set; only its own not-found code means it is already gone."""
    try:
        ec2.delete_dhcp_options(DhcpOptionsId=set_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidDhcpOptionsID.NotFound":
            raise


def _refusal(fn):
    """(code, message) of the refusal ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeDhcpOptions refuses a NextToken it never issued with InvalidParameterValue, while
    the token it issued for the same filter resumes the listing with the remaining sets.
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-dhcp-tok-")
    filters = [{"Name": "tag:sim2real-page", "Values": [marker]}]

    created = set()
    for i in range(_SETS):
        resp = ec2.create_dhcp_options(
            DhcpConfigurations=[{"Key": "domain-name", "Values": [f"tok{i}.example.org"]}],
            TagSpecifications=[{
                "ResourceType": "dhcp-options",
                "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "sim2real-page", "Value": marker}],
            }],
        )
        set_id = resp["DhcpOptions"]["DhcpOptionsId"]
        ctx.on_cleanup(lambda sid=set_id: _remove(ec2, sid))
        assert re.fullmatch(r"dopt-[0-9a-f]{8,17}", set_id), f"unexpected DHCP options id shape {set_id!r}"
        created.add(set_id)

    deadline = time.monotonic() + 120
    while True:
        listed = {d["DhcpOptionsId"] for d in ec2.describe_dhcp_options(Filters=filters)["DhcpOptions"]}
        if listed == created:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"filtered listing holds {len(listed & created)} of the {_SETS} sets")
        time.sleep(2)

    first = ec2.describe_dhcp_options(Filters=filters, MaxResults=_PAGE)
    seen = [d["DhcpOptionsId"] for d in first["DhcpOptions"]]
    issued = first.get("NextToken")
    assert issued, f"{_SETS} sets at MaxResults={_PAGE} returned no NextToken after {len(seen)} set(s)"

    code, message = _refusal(
        lambda: ec2.describe_dhcp_options(Filters=filters, MaxResults=_PAGE, NextToken=_FORGED)
    )
    expected = f"Value ( {_FORGED} ) for parameter NextToken is invalid. The token is invalid."
    assert (code, message) == ("InvalidParameterValue", expected), (
        f"a never-issued NextToken gave {code!r}: {message!r}"
    )

    # The legal neighbour: the token AWS issued resumes the same listing to its end.
    token = issued
    for _ in range(30):
        page = ec2.describe_dhcp_options(Filters=filters, MaxResults=_PAGE, NextToken=token)
        seen.extend(d["DhcpOptionsId"] for d in page["DhcpOptions"])
        token = page.get("NextToken")
        if not token:
            break
    assert token is None, "the issued token chain did not end within 30 pages"
    assert len(seen) == len(set(seen)), f"a set was listed twice across pages: {len(seen)} entries"
    assert set(seen) == created, f"the issued tokens walked {len(set(seen) & created)} of {_SETS} sets"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
