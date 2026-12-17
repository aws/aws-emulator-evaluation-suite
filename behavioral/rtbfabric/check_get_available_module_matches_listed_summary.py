"""get-available-module-matches-listed-summary."""
from __future__ import annotations

import datetime

from behavioral_harness import tags

CHECK = "get-available-module-matches-listed-summary"
GROUP = "discovery"
SERVICES = ["rtbfabric"]

_SHARED = ("moduleId", "moduleArn", "moduleName", "subscriptionType", "subscriptionStatus")


def _built_ins(rtb) -> list[dict]:
    """The AWS_BUILT_IN module summaries across every page."""
    found: list[dict] = []
    token = None
    for _ in range(25):
        call = {"subscriptionType": "AWS_BUILT_IN"}
        if token:
            call["nextToken"] = token
        resp = rtb.list_available_modules(**call)
        found.extend(resp["modules"])
        token = resp.get("nextToken")
        if not token:
            return found
    raise AssertionError("ListAvailableModules still had a nextToken after 25 pages")


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetAvailableModule returns, for every listed built-in module, the identity and access the
    listing shows plus a creation time and description, and no Marketplace product id.

    Reference: https://docs.aws.amazon.com/rtb-fabric/latest/api/API_GetAvailableModule.html
    """
    rtb = ctx.client("rtbfabric")

    summaries = _built_ins(rtb)
    assert summaries, "ListAvailableModules(subscriptionType=AWS_BUILT_IN) returned no modules"

    for summary in summaries:
        mid = summary["moduleId"]
        detail = rtb.get_available_module(moduleId=mid)
        for field in _SHARED:
            assert detail.get(field) == summary[field], (
                f"{mid}: GetAvailableModule {field}={detail.get(field)!r}, listed {summary[field]!r}"
            )
        assert isinstance(detail.get("createdAt"), datetime.datetime), (
            f"{mid}: createdAt is {detail.get('createdAt')!r}, not a timestamp"
        )
        assert len(detail.get("description", "")) <= 1024, (
            f"{mid}: description runs {len(detail['description'])} characters, over 1024"
        )
        assert "marketplaceProductId" not in detail, (
            f"{mid}: a built-in module carries marketplaceProductId {detail['marketplaceProductId']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
