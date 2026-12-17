"""describe-broker-engine-types-refuses-max-results-4-and-101-pages-at-5-and-100."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-broker-engine-types-refuses-max-results-4-and-101-pages-at-5-and-100"
GROUP = "negative-classes"
SERVICES = ["mq"]


def _engine_pages(mq, page_size: int) -> list[list[str]]:
    """The EngineType of every entry, one list per page, following NextToken to the end."""
    pages: list[list[str]] = []
    kwargs = {"EngineType": "ACTIVEMQ", "MaxResults": page_size}
    for _ in range(50):
        resp = mq.describe_broker_engine_types(**kwargs)
        pages.append([e["EngineType"] for e in resp["BrokerEngineTypes"]])
        token = resp.get("NextToken")
        if not token:
            return pages
        kwargs["NextToken"] = token
    raise AssertionError(f"paging at MaxResults={page_size} did not end after 50 pages")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeBrokerEngineTypes refuses maxResults 4 and 101, just outside 5 to 100, while both
    ends are accepted: each page honours its size, and paging at 5 lists what one page at 100 does.
    """
    mq = ctx.client("mq")

    for outside in (4, 101):
        code, message = _refusal(
            lambda n=outside: mq.describe_broker_engine_types(EngineType="ACTIVEMQ", MaxResults=n)
        )
        assert (code, message) == (
            "BadRequestException",
            f"Max results value [{outside}] must be between [5] and [100].",
        ), f"MaxResults={outside} was refused with {code!r} {message!r}"

    small = _engine_pages(mq, 5)
    for i, page in enumerate(small):
        assert len(page) <= 5, f"page {i} at MaxResults=5 held {len(page)} entries: {page!r}"
        assert page or i == 0, f"page {i} at MaxResults=5 was empty but followed a NextToken"
    paged = [engine for page in small for engine in page]
    assert paged, f"no ACTIVEMQ engine type listed at MaxResults=5: {small!r}"
    assert set(paged) == {"ACTIVEMQ"}, f"the ACTIVEMQ filter listed other engine types: {paged!r}"

    large = _engine_pages(mq, 100)
    assert len(large) == 1, f"MaxResults=100 needed {len(large)} pages for {paged!r}: {large!r}"
    assert large[0] == paged, (
        f"one page at MaxResults=100 listed {large[0]!r}, paging at 5 listed {paged!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
