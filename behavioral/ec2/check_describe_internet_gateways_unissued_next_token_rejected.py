"""describe-internet-gateways-unissued-next-token-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-internet-gateways-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["ec2"]

_PAGE = 5
_FORGED = "not-a-token"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _paged_ids(ec2, filters) -> list[str]:
    """Every gateway id the filtered listing yields, page by page, in the order served."""
    ids: list[str] = []
    token = None
    for _ in range(20):
        req = {"Filters": filters, "MaxResults": _PAGE}
        if token:
            req["NextToken"] = token
        page = ec2.describe_internet_gateways(**req)
        got = [g["InternetGatewayId"] for g in page["InternetGateways"]]
        assert len(got) <= _PAGE, f"a page of MaxResults={_PAGE} held {len(got)} gateways"
        ids.extend(got)
        token = page.get("NextToken")
        if not token:
            return ids
    raise AssertionError("the filtered listing still issued a NextToken after 20 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeInternetGateways pages a tag-filtered listing to the check's own gateway, and the same
    request carrying a NextToken it never issued is refused with InvalidParameterValue.
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-igwpage-")
    made = ec2.create_internet_gateway(TagSpecifications=[{
        "ResourceType": "internet-gateway",
        "Tags": [{"Key": "Name", "Value": marker}, {"Key": "sim2real", "Value": marker}],
    }])["InternetGateway"]
    igw_id = made["InternetGatewayId"]

    def _delete(gid=igw_id):
        try:
            ec2.delete_internet_gateway(InternetGatewayId=gid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInternetGatewayID.NotFound":
                raise

    ctx.on_cleanup(_delete)
    assert re.fullmatch(r"igw-[0-9a-f]{8,17}", igw_id), f"gateway id has shape {igw_id!r}"

    filters = [{"Name": "tag:sim2real", "Values": [marker]}]
    deadline = time.monotonic() + 60
    while True:
        ids = _paged_ids(ec2, filters)
        if ids:
            break
        assert time.monotonic() < deadline, "the tag-filtered listing never served the new gateway"
        time.sleep(2)
    assert ids == [igw_id], f"the paged listing yielded {len(ids)} ids, expected the one gateway"

    code, message = _refusal(lambda: ec2.describe_internet_gateways(
        Filters=filters, MaxResults=_PAGE, NextToken=_FORGED))
    expected = f"Value ( {_FORGED} ) for parameter NextToken is invalid. The token is invalid."
    assert (code, message) == ("InvalidParameterValue", expected), (
        f"an unissued NextToken was refused with {code!r}: {message!r}"
    )

    again = _paged_ids(ec2, filters)
    assert again == [igw_id], f"after the refusal the listing yielded {len(again)} ids, expected one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
