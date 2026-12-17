"""list-access-policies-page-size-out-of-range-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-access-policies-page-size-out-of-range-rejected"
GROUP = "pagination-validation"
SERVICES = ["eks"]

_RANGE_MESSAGE = "maxResults must be a number between 1 and 100."


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _arns(page: dict) -> list[str]:
    return [p["arn"] for p in page["accessPolicies"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListAccessPolicies honours page sizes 1 and 100, a size-1 page continuing into the next without
    overlap, and refuses 0 and 101 as outside 1 to 100 with the same message.
    """
    eks = ctx.client("eks")

    first = eks.list_access_policies(maxResults=1)
    assert len(first["accessPolicies"]) == 1, f"a page of size 1 held {_arns(first)!r}"
    token = first.get("nextToken")
    assert token, f"a size-1 page of a multi-policy listing returned no continuation token: {first!r}"
    second = eks.list_access_policies(maxResults=1, nextToken=token)
    assert len(second["accessPolicies"]) == 1, f"the continued size-1 page held {_arns(second)!r}"
    assert _arns(second) != _arns(first), f"the continued page repeated the first: {_arns(first)!r}"

    wide = eks.list_access_policies(maxResults=100)
    wide_arns = _arns(wide)
    assert 2 <= len(wide_arns) <= 100, f"a page of size 100 held {len(wide_arns)} policies"
    assert len(set(wide_arns)) == len(wide_arns), f"the size-100 page repeats policies: {wide_arns!r}"
    missing = [a for a in _arns(first) + _arns(second) if a not in wide_arns]
    assert missing == [], f"the size-1 pages named {missing!r}, absent from the size-100 page"
    for policy in wide["accessPolicies"]:
        assert policy["arn"] == f"arn:aws:eks::aws:cluster-access-policy/{policy['name']}", (
            f"policy {policy['name']!r} has ARN {policy['arn']!r}")

    # The SDK checks the lower bound itself; switch that off so the service answers both bounds.
    raw = ctx.client("eks", config=Config(parameter_validation=False))
    for size in (0, 101):
        got = _refusal(lambda size=size: raw.list_access_policies(maxResults=size))
        assert got == ("InvalidParameterException", _RANGE_MESSAGE), (
            f"maxResults {size} answered {got!r}, expected InvalidParameterException {_RANGE_MESSAGE!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
