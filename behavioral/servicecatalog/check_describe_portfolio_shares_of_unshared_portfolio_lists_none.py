"""describe-portfolio-shares-of-unshared-portfolio-lists-none."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-portfolio-shares-of-unshared-portfolio-lists-none"
GROUP = "portfolio-shares"
SERVICES = ["servicecatalog"]

_PORT = re.compile(r"^port-[a-z0-9]+$")


def _error_of(fn) -> tuple:
    """(Error.Code, Error.Message) that ``fn`` raises; returning normally fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, got a success: {answer!r}")


def _shares(sc, portfolio_id: str, share_type: str) -> list:
    """Every share detail of one type, following NextPageToken (the SDK has no paginator for it)."""
    details, token = [], None
    for _ in range(20):
        kwargs = {"PortfolioId": portfolio_id, "Type": share_type}
        if token:
            kwargs["PageToken"] = token
        page = sc.describe_portfolio_shares(**kwargs)
        details.extend(page["PortfolioShareDetails"])
        token = page.get("NextPageToken")
        if not token:
            return details
    raise AssertionError(f"DescribePortfolioShares {share_type} still paging after 20 pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """DescribePortfolioShares answers a never-shared portfolio's ACCOUNT shares with an empty
    PortfolioShareDetails list, and refuses the same id once the portfolio is deleted.
    """
    sc = ctx.client("servicecatalog")
    pid = sc.create_portfolio(
        DisplayName=ctx.unique_name("sim2real-sc-shares-"), ProviderName="catalog-admins",
        IdempotencyToken=uuid.uuid4().hex, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["PortfolioDetail"]["Id"]

    def _delete() -> None:
        try:
            sc.delete_portfolio(Id=pid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    ctx.on_cleanup(_delete)
    assert _PORT.match(pid), f"portfolio id {pid!r} is not a port- identifier"

    found = _shares(sc, pid, "ACCOUNT")
    assert found == [], f"an unshared portfolio reported account shares {found!r}"

    sc.delete_portfolio(Id=pid)
    got = _error_of(lambda: sc.describe_portfolio_shares(PortfolioId=pid, Type="ACCOUNT"))
    assert got == ("ResourceNotFoundException", f"Portfolio {pid} not found."), (
        f"DescribePortfolioShares ACCOUNT on the deleted portfolio gave {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
