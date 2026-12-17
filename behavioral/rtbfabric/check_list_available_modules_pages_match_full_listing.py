"""list-available-modules-pages-match-full-listing."""
from __future__ import annotations

import re

from behavioral_harness import tags

CHECK = "list-available-modules-pages-match-full-listing"
GROUP = "discovery"
SERVICES = ["rtbfabric"]

_BUILT_INS = {"module-rateLimiter", "module-noBid", "module-openrtbAttributeFilter"}


def _pages(rtb, **kwargs) -> list[list[dict]]:
    """Every page of ListAvailableModules for ``kwargs``, following nextToken to the end."""
    pages: list[list[dict]] = []
    token = None
    for _ in range(25):
        call = dict(kwargs)
        if token:
            call["nextToken"] = token
        resp = rtb.list_available_modules(**call)
        pages.append(resp["modules"])
        token = resp.get("nextToken")
        if not token:
            return pages
    raise AssertionError(f"ListAvailableModules{kwargs!r} still had a nextToken after 25 pages")


@tags("axis:happy-path", "cap:c2", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Single-module pages of ListAvailableModules add up to the unpaged listing, and the
    AWS_BUILT_IN filter returns exactly the built-in entries, the documented three among them,
    each ACTIVE with no Marketplace product id.

    Reference: https://docs.aws.amazon.com/rtb-fabric/latest/api/API_ListAvailableModules.html
    Reference: https://docs.aws.amazon.com/rtb-fabric/latest/userguide/discovering-attaching-modules.html
    """
    rtb = ctx.client("rtbfabric")

    full = [m for page in _pages(rtb) for m in page]
    full_ids = [m["moduleId"] for m in full]
    assert len(full_ids) == len(set(full_ids)), f"the unpaged listing repeats a module: {full_ids!r}"

    single_pages = _pages(rtb, maxResults=1)
    oversized = [len(p) for p in single_pages if len(p) > 1]
    assert not oversized, f"maxResults=1 returned pages of {oversized!r} modules"
    paged_ids = [m["moduleId"] for page in single_pages for m in page]
    assert sorted(paged_ids) == sorted(full_ids), (
        f"single-module pages listed {sorted(paged_ids)!r}, the unpaged listing {sorted(full_ids)!r}"
    )

    for module in full:
        mid = module["moduleId"]
        assert re.fullmatch(r"module-[a-zA-Z0-9]{1,25}", mid), f"module id {mid!r} breaks its pattern"
        arn_form = rf"arn:aws[a-z-]*:rtbfabric:{re.escape(ctx.region)}::modules/{re.escape(mid)}"
        assert re.fullmatch(arn_form, module["moduleArn"]), (
            f"{mid}: moduleArn {module['moduleArn']!r} is not the module's ARN in {ctx.region}"
        )
        if module["subscriptionType"] == "AWS_BUILT_IN":
            assert module["subscriptionStatus"] == "ACTIVE", (
                f"{mid}: a built-in module has subscriptionStatus {module['subscriptionStatus']!r}"
            )
            assert "marketplaceProductId" not in module, (
                f"{mid}: a built-in module carries a marketplaceProductId"
            )

    built_in = [m for page in _pages(rtb, subscriptionType="AWS_BUILT_IN", maxResults=2) for m in page]
    kinds = sorted({m["subscriptionType"] for m in built_in})
    assert kinds == ["AWS_BUILT_IN"], f"the AWS_BUILT_IN filter returned subscription types {kinds!r}"
    built_in_ids = sorted(m["moduleId"] for m in built_in)
    expected = sorted(m["moduleId"] for m in full if m["subscriptionType"] == "AWS_BUILT_IN")
    assert built_in_ids == expected, (
        f"the AWS_BUILT_IN filter listed {built_in_ids!r}; the unfiltered built-ins are {expected!r}"
    )
    missing = sorted(_BUILT_INS - set(built_in_ids))
    assert not missing, f"documented built-in modules absent from the listing: {missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
