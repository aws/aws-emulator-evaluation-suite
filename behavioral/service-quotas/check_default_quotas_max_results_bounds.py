"""default-quotas-max-results-bounds."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'default-quotas-max-results-bounds'
GROUP = 'validation'
SERVICES = ['service-quotas']

_SERVICE = "ec2"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _walk(ctx, sq, max_results: int, token: str | None = None) -> list[list[str]]:
    """Quota codes page by page from ``token`` to the last page, at ``max_results`` per page."""
    pages: list[list[str]] = []
    while True:
        kwargs = {"ServiceCode": _SERVICE, "MaxResults": max_results}
        if token:
            kwargs["NextToken"] = token
        resp = sq.list_aws_default_service_quotas(**kwargs)
        pages.append([q["QuotaCode"] for q in resp["Quotas"]])
        token = resp.get("NextToken")
        if not token:
            return pages
        left = ctx.time_left()
        assert left is None or left > 30, (
            f"MaxResults={max_results} listing still had a continuation token after {len(pages)} pages"
        )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListAWSDefaultServiceQuotas accepts MaxResults 1 and 100: a page never exceeds it, 100 returns
    more than one quota on a page, and a listing cut at 1 resumes onto the same set; 0 and 101 are
    refused with a validation error naming the bound.
    """
    sq = ctx.client("service-quotas")
    raw = ctx.client("service-quotas", config=Config(parameter_validation=False))

    full = _walk(ctx, sq, 100)
    for i, page in enumerate(full):
        assert len(page) <= 100, f"page {i} at MaxResults=100 held {len(page)} quotas"
    codes = [c for page in full for c in page]
    assert codes, f"MaxResults=100 listing of {_SERVICE!r} returned no quotas: {full!r}"
    assert len(codes) == len(set(codes)), (
        f"MaxResults=100 pages repeated a quota code across or within pages: {len(codes)} codes, "
        f"{len(set(codes))} distinct"
    )

    first = sq.list_aws_default_service_quotas(ServiceCode=_SERVICE, MaxResults=1)
    head = [q["QuotaCode"] for q in first["Quotas"]]
    assert len(head) <= 1, f"MaxResults=1 returned {len(head)} quotas: {head!r}"
    token = first.get("NextToken")
    assert token, (
        f"MaxResults=1 over {len(codes)} quotas returned no continuation token; keys {sorted(first)!r}"
    )
    widest = max(len(page) for page in full)
    assert widest > 1, (
        f"MaxResults=100 over {len(codes)} quotas never returned more than one quota on a page "
        f"across {len(full)} pages"
    )
    rest = [c for page in _walk(ctx, sq, 100, token) for c in page]
    resumed = head + rest
    assert len(resumed) == len(set(resumed)), (
        f"resuming after a MaxResults=1 page repeated a quota code: {len(resumed)} codes, "
        f"{len(set(resumed))} distinct"
    )
    assert set(resumed) == set(codes), (
        f"a listing cut at MaxResults=1 and resumed differs from the MaxResults=100 listing: "
        f"missing {sorted(set(codes) - set(resumed))!r}, extra {sorted(set(resumed) - set(codes))!r}"
    )

    code, msg = _refusal(lambda: raw.list_aws_default_service_quotas(ServiceCode=_SERVICE, MaxResults=0))
    assert code == "ValidationException", f"MaxResults=0 was refused with {code!r}: {msg!r}"
    want_low = (
        "1 validation error detected: Value at 'maxResults' failed to satisfy constraint: "
        "Member must have value greater than or equal to 1"
    )
    assert msg == want_low, f"MaxResults=0 refusal message was {msg!r}, expected {want_low!r}"

    code, msg = _refusal(
        lambda: raw.list_aws_default_service_quotas(ServiceCode=_SERVICE, MaxResults=101)
    )
    assert code == "ValidationException", f"MaxResults=101 was refused with {code!r}: {msg!r}"
    want_high = (
        "1 validation error detected: Value at 'maxResults' failed to satisfy constraint: "
        "Member must have value less than or equal to 100"
    )
    assert msg == want_high, f"MaxResults=101 refusal message was {msg!r}, expected {want_high!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
