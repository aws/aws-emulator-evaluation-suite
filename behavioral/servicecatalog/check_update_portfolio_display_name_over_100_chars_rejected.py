"""update-portfolio-display-name-over-100-chars-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-portfolio-display-name-over-100-chars-rejected"
GROUP = "portfolios"
SERVICES = ["servicecatalog"]


def _code_and_message(fn) -> tuple:
    """What ``fn`` is refused with; a call that goes through raises with its response."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the update was accepted: {reply!r}")


def _padded(stem: str, size: int) -> str:
    assert len(stem) < size, f"name stem is already {len(stem)} characters"
    return stem + "n" * (size - len(stem))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdatePortfolio accepts a 100-character DisplayName and refuses a 101-character one,
    leaving the portfolio's name and description as the last accepted update set them.
    """
    sc = ctx.client("servicecatalog")
    stem = ctx.unique_name("sim2real-sc-len-")
    pid = sc.create_portfolio(
        DisplayName=stem, ProviderName="catalog-admins", Description="as created",
        IdempotencyToken=uuid.uuid4().hex, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["PortfolioDetail"]["Id"]

    def _remove() -> None:
        try:
            sc.delete_portfolio(Id=pid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    ctx.on_cleanup(_remove)
    assert pid.startswith("port-"), f"portfolio id {pid!r} is not a port- identifier"

    at_limit = _padded(stem, 100)
    out = sc.update_portfolio(Id=pid, DisplayName=at_limit, Description="at the limit")
    assert out["PortfolioDetail"]["DisplayName"] == at_limit, (
        f"the 100-character update returned a {len(out['PortfolioDetail']['DisplayName'])}-character name")

    over = _padded(stem, 101)
    got = _code_and_message(
        lambda: sc.update_portfolio(Id=pid, DisplayName=over, Description="over the limit"))
    want = ("ValidationException",
            f"1 validation error detected: Value '{over}' at 'displayName' failed to satisfy "
            "constraint: Member must have length less than or equal to 100")
    assert got == want, f"a 101-character DisplayName gave {got!r}"

    now = sc.describe_portfolio(Id=pid)["PortfolioDetail"]
    seen = (now.get("DisplayName") == at_limit, now.get("Description"))
    assert seen == (True, "at the limit"), (
        f"after the refusal the portfolio holds a {len(now.get('DisplayName', ''))}-character name "
        f"and description {now.get('Description')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
