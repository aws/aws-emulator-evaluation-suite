"""instance-type-offerings-unissued-next-token-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "instance-type-offerings-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["ec2"]

_REQUEST = {"LocationType": "availability-zone",
            "Filters": [{"Name": "instance-type", "Values": ["t3.micro", "t3.small", "t3.medium"]}]}
_PAGE = 5
_MAX_PAGES = 30


def _error(fn):
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _offer_ids(page):
    return [(o["InstanceType"], o["Location"]) for o in page["InstanceTypeOfferings"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A NextToken the service never issued is refused as malformed, while the token the first
    page did issue resumes the identical request and leads to every remaining offering once.
    """
    ec2 = ctx.client("ec2")

    everything = ec2.describe_instance_type_offerings(**_REQUEST)
    assert not everything.get("NextToken"), "the unpaged filtered listing carried a NextToken"
    wanted = sorted(_offer_ids(everything))
    assert len(wanted) > _PAGE, f"the filter matched {len(wanted)} offerings, one page's worth"

    first = ec2.describe_instance_type_offerings(MaxResults=_PAGE, **_REQUEST)
    issued = first.get("NextToken")
    assert issued, f"a first page of {len(first['InstanceTypeOfferings'])} carried no NextToken"

    code, message = _error(lambda: ec2.describe_instance_type_offerings(
        MaxResults=_PAGE, NextToken="not-a-token", **_REQUEST))
    assert code == "InvalidPaginationToken.Malformed", f"an unissued NextToken answered {code!r}"
    assert message == "Unable to parse NextToken", f"the refusal said {message!r}"

    seen = _offer_ids(first)
    token = issued
    for _ in range(_MAX_PAGES):
        page = ec2.describe_instance_type_offerings(MaxResults=_PAGE, NextToken=token, **_REQUEST)
        got = _offer_ids(page)
        assert len(got) <= _PAGE, f"a page after the issued token held {len(got)} offerings"
        seen.extend(got)
        token = page.get("NextToken")
        if not token:
            break
    else:
        raise AssertionError(f"the issued token's chain still carried a NextToken after "
                             f"{_MAX_PAGES} pages")

    assert len(seen) == len(set(seen)), (
        f"{len(seen) - len(set(seen))} offering(s) came back on more than one page")
    assert sorted(seen) == wanted, (
        f"the first page and the issued token's chain held {len(seen)} offerings, the unpaged "
        f"listing {len(wanted)}; missing {sorted(set(wanted) - set(seen))!r}, "
        f"unexpected {sorted(set(seen) - set(wanted))!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
