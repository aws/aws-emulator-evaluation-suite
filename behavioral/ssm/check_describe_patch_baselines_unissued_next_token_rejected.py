"""describe-patch-baselines-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-patch-baselines-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["ssm"]

_ID_SHAPE = re.compile(r"pb-[0-9a-f]{17}")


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


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises, quoting the reply."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {reply!r}")


def _walk(ssm, query: dict) -> list[tuple[str | None, list[str]]]:
    """``(token sent, baseline ids returned)`` for every page; filtered pages may be empty."""
    walk, token = [], None
    for _ in range(60):
        reply = ssm.describe_patch_baselines(**query, **({"NextToken": token} if token else {}))
        walk.append((token, [b["BaselineId"] for b in reply["BaselineIdentities"]]))
        token = reply.get("NextToken")
        if not token:
            return walk
    raise AssertionError("the listing was still issuing tokens after 60 pages")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribePatchBaselines refuses a NextToken it never issued with ValidationException, while
    the tokens it issued for the same filter walk to both created baselines and stay usable."""
    ssm = ctx.client("ssm")
    prefix = ctx.unique_name("sim2real-pbtoken-")
    query = {"Filters": [{"Key": "NAME_PREFIX", "Values": [prefix]}], "MaxResults": 1}

    own = set()
    for index in range(2):
        baseline_id = ssm.create_patch_baseline(
            Name=f"{prefix}-{index}",
            OperatingSystem="AMAZON_LINUX_2023",
            ApprovedPatches=["curl"],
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

    # The listing may lag the creates: walk again until both created baselines appear.
    deadline = time.monotonic() + 60
    while True:
        walk = _walk(ssm, query)
        seen = {b for _, ids in walk for b in ids}
        if seen == own or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert seen == own, (
        f"walking the issued tokens found {len(seen & own)} of the 2 created baselines and "
        f"{len(seen - own)} other(s)"
    )
    issued, issued_ids = next((t, ids) for t, ids in walk if t)

    forged = base64.b64encode(f"{prefix}-0".encode()).decode()
    got = _refused(lambda: ssm.describe_patch_baselines(NextToken=forged, **query))
    assert got == ("ValidationException", "Invalid Token"), f"an unissued NextToken was answered {got!r}"

    again = ssm.describe_patch_baselines(NextToken=issued, **query)
    again_ids = [b["BaselineId"] for b in again["BaselineIdentities"]]
    assert again_ids == issued_ids, (
        f"after the refusal the first issued token returned {len(again_ids)} row(s), not the "
        f"{len(issued_ids)} it returned before"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
