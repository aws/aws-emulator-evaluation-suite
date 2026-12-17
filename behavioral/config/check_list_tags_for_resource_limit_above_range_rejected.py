"""list-tags-for-resource-limit-above-range-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-tags-for-resource-limit-above-range-rejected"
GROUP = "tagging"
SERVICES = ["config"]


def _throttle_safe(fn, attempts: int = 6):
    """Run ``fn``; a ThrottlingException backs off and retries, any other error propagates."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ThrottlingException" or attempt == attempts - 1:
                raise
            time.sleep(min(2.0 * (2 ** attempt), 16.0))
    raise AssertionError("unreachable")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTagsForResource accepts a Limit of 100, the top of its range, and refuses 101: the refused
    page returns nothing while the same request at 100 lists every tag and the tag set is unchanged.
    """
    cfg = ctx.client("config")
    name = ctx.unique_name("sim2real-taglimit-")
    want = {"sim2real": CHECK, "tier": "gold", "zone": "north"}
    arn = _throttle_safe(
        lambda: cfg.put_stored_query(
            StoredQuery={"QueryName": name, "Expression": "SELECT resourceId"},
            Tags=[{"Key": k, "Value": v} for k, v in want.items()],
        )
    )["QueryArn"]
    ctx.on_cleanup(
        _teardown(
            lambda: _throttle_safe(lambda: cfg.delete_stored_query(QueryName=name)),
            "ResourceNotFoundException",
        )
    )

    # Tags written at create may take a moment to list; the legal neighbour at the cap waits for them.
    deadline = time.monotonic() + 60
    while True:
        at_cap = _throttle_safe(lambda: cfg.list_tags_for_resource(ResourceArn=arn, Limit=100))
        listed = {t["Key"]: t["Value"] for t in at_cap.get("Tags", [])}
        if listed == want:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"Limit=100 listed {listed!r}, expected {want!r}")
        time.sleep(2)
    assert "NextToken" not in at_cap, "Limit=100 over 3 tags still returned a NextToken"

    got = _error(lambda: cfg.list_tags_for_resource(ResourceArn=arn, Limit=101))
    over = (
        "1 validation error detected: Value '101' at 'limit' failed to satisfy constraint: "
        "Member must have value less than or equal to 100"
    )
    assert got == ("ValidationException", over), f"Limit=101 was answered {got!r}"

    after = {
        t["Key"]: t["Value"]
        for t in _throttle_safe(lambda: cfg.list_tags_for_resource(ResourceArn=arn))["Tags"]
    }
    assert after == want, f"after the refused read the tag set is {after!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
