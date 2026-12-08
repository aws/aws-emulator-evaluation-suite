"""describe-patch-baselines-one-item-pages-concatenate-to-full-list."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-patch-baselines-one-item-pages-concatenate-to-full-list"
GROUP = "pagination"
SERVICES = ["ssm"]

_ID_SHAPE = re.compile(r"pb-[0-9a-f]{17}")
_COUNT = 3


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _pages(ssm, prefix: str, page_size: int) -> list[list[str]]:
    """Every page of the prefix-filtered listing at ``page_size``, as lists of baseline ids."""
    pages, token = [], None
    # A filtered page may be empty while the walk continues, so the bound covers every baseline.
    for _ in range(60):
        kwargs = {"Filters": [{"Key": "NAME_PREFIX", "Values": [prefix]}], "MaxResults": page_size}
        if token:
            kwargs["NextToken"] = token
        reply = ssm.describe_patch_baselines(**kwargs)
        pages.append([b["BaselineId"] for b in reply["BaselineIdentities"]])
        token = reply.get("NextToken")
        if not token:
            return pages
    raise AssertionError(f"the listing was still issuing tokens after 60 pages: {pages!r}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribePatchBaselines at MaxResults=1 returns pages of at most one baseline whose
    concatenation holds the same baselines as the unpaged listing, none of them twice."""
    ssm = ctx.client("ssm")
    prefix = ctx.unique_name("sim2real-pbpage-")

    own = set()
    for index in range(_COUNT):
        baseline_id = ssm.create_patch_baseline(
            Name=f"{prefix}-{index}",
            OperatingSystem="AMAZON_LINUX_2023",
            ApprovedPatches=["bash"],
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["BaselineId"]
        ctx.on_cleanup(
            _teardown(
                lambda b=baseline_id: ssm.delete_patch_baseline(BaselineId=b),
                "DoesNotExistException",
            )
        )
        assert _ID_SHAPE.fullmatch(baseline_id), (
            f"CreatePatchBaseline returned BaselineId {baseline_id!r}"
        )
        own.add(baseline_id)

    # The listing may lag the creates: poll the unpaged form until all three are present.
    deadline = time.monotonic() + 60
    while True:
        full = [b for page in _pages(ssm, prefix, 100) for b in page]
        if set(full) == own or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert sorted(full) == sorted(own), (
        f"the unpaged listing of the prefix holds {len(full)} id(s), {len(set(full) & own)} of "
        f"the {_COUNT} created"
    )

    paged = _pages(ssm, prefix, 1)
    oversized = [page for page in paged if len(page) > 1]
    assert not oversized, f"MaxResults=1 produced pages of {[len(p) for p in oversized]} items"
    joined = [b for page in paged for b in page]
    assert len(joined) == len(set(joined)), (
        f"the one-item pages repeat a baseline: page sizes {[len(p) for p in paged]}, "
        f"{len(joined)} rows for {len(set(joined))} ids"
    )
    assert sorted(joined) == sorted(full), (
        f"the one-item pages hold {len(joined)} row(s), {len(set(joined) & own)} of the created "
        f"baselines, unlike the unpaged listing of {len(full)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
