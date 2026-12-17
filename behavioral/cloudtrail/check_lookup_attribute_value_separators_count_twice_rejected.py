"""lookup-attribute-value-separators-count-twice-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lookup-attribute-value-separators-count-twice-rejected"
GROUP = "event-history"
SERVICES = ["cloudtrail"]

# Far past any AttributeValue limit in plain characters: the upper end of the boundary search.
_OVERSIZE = 4096


def _plain(limit: int) -> str:
    return f"The maximum attribute value length is {limit} characters."


def _doubled(limit: int) -> str:
    return _plain(limit) + (
        " The following characters ('_', ' ', ',', '\\n') count as two characters"
        " towards this limit."
    )


def _refusal(fn) -> tuple[str, str]:
    """(Error.Code, Error.Message) of the refused call; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the lookup to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """LookupEvents weighs '_', ' ', ',' and newline as two characters against the
    AttributeValue length limit that plain characters pass up to, so a value under that limit in
    raw characters is refused, and the refusal states the limit and the doubling.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupAttribute.html
    """
    ct = ctx.client("cloudtrail")

    def lookup(value: str):
        return ct.lookup_events(
            LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": value}],
            MaxResults=1,
        )

    def accepted(value: str) -> bool:
        try:
            lookup(value)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidLookupAttributesException":
                raise
            return False
        return True

    # The plain-character limit, found from what is accepted and refused rather than assumed.
    low, high = 1, _OVERSIZE
    while high - low > 1:
        mid = (low + high) // 2
        if accepted("q" * mid):
            low = mid
        else:
            high = mid
    limit = low
    half = limit // 2

    # Plain characters pass up to the limit; each separator weighs two against it.
    for label, value in (
        (f"{limit} 'q'", "q" * limit),
        (f"{half} underscores", "_" * half),
        (f"{limit - 2} 'q' and one comma", "q" * (limit - 2) + ","),
    ):
        events = lookup(value)["Events"]
        assert events == [], f"{label} weighs at most {limit} and names no event, got {events!r}"

    for label, value, expected in (
        (f"{limit + 1} 'q'", "q" * (limit + 1), _plain(limit)),
        (f"{half + 1} underscores", "_" * (half + 1), _doubled(limit)),
        (f"{half + 1} spaces", " " * (half + 1), _doubled(limit)),
        (f"{limit - 1} 'q' and one newline", "q" * (limit - 1) + "\n", _doubled(limit)),
        (f"{limit - 1} 'q' and one comma", "q" * (limit - 1) + ",", _doubled(limit)),
    ):
        got = _refusal(lambda v=value: lookup(v))
        want = ("InvalidLookupAttributesException", expected)
        assert got == want, f"{label} ({len(value)} raw characters): got {got!r}, expected {want!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
