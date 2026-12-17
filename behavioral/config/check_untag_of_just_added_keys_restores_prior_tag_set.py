"""untag-of-just-added-keys-restores-prior-tag-set."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-of-just-added-keys-restores-prior-tag-set"
GROUP = "tagging"
SERVICES = ["config"]

_EXPRESSION = "SELECT resourceId, resourceType WHERE resourceType = 'AWS::S3::Bucket'"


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


def _tag_map(cfg, arn: str) -> dict[str, str]:
    """The resource's whole tag set, every page of ListTagsForResource joined."""
    found: dict[str, str] = {}
    token = None
    for _ in range(20):
        req = {"ResourceArn": arn, **({"NextToken": token} if token else {})}
        out = _throttle_safe(lambda r=req: cfg.list_tags_for_resource(**r))
        found.update({t["Key"]: t["Value"] for t in out.get("Tags", [])})
        token = out.get("NextToken")
        if not token:
            return found
    raise AssertionError("ListTagsForResource kept returning a NextToken after 20 pages")


def _settles_to(cfg, arn: str, want: dict[str, str], what: str) -> dict[str, str]:
    """Poll the tag set until it equals ``want``; raise quoting the last read if it never does."""
    deadline = time.monotonic() + 60
    while True:
        got = _tag_map(cfg, arn)
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: tag set read {got!r}, expected {want!r}")
        time.sleep(2)


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Untagging exactly the keys TagResource just added gives back the tag set listed before it,
    leaves the stored query itself untouched, and the deleted query's tags are no longer readable.
    """
    cfg = ctx.client("config")
    name = ctx.unique_name("sim2real-tagback-")
    initial = {"sim2real": CHECK, "team": "ledger"}
    out = _throttle_safe(
        lambda: cfg.put_stored_query(
            StoredQuery={"QueryName": name, "Expression": _EXPRESSION},
            Tags=[{"Key": k, "Value": v} for k, v in initial.items()],
        )
    )
    ctx.on_cleanup(
        _teardown(
            lambda: _throttle_safe(lambda: cfg.delete_stored_query(QueryName=name)),
            "ResourceNotFoundException",
        )
    )
    arn = out["QueryArn"]

    before = _settles_to(cfg, arn, initial, "after create")

    added = {"stage": "blue", "cost-centre": "4711"}
    _throttle_safe(
        lambda: cfg.tag_resource(
            ResourceArn=arn, Tags=[{"Key": k, "Value": v} for k, v in added.items()]
        )
    )
    _settles_to(cfg, arn, {**before, **added}, "after TagResource")

    _throttle_safe(lambda: cfg.untag_resource(ResourceArn=arn, TagKeys=sorted(added)))
    restored = _settles_to(cfg, arn, before, "after UntagResource of the added keys")
    assert restored == before, f"restored tag set {restored!r} differs from {before!r}"

    query = _throttle_safe(lambda: cfg.get_stored_query(QueryName=name))["StoredQuery"]
    assert query["Expression"] == _EXPRESSION, (
        f"tagging changed the stored expression to {query['Expression']!r}"
    )
    assert query["QueryArn"] == arn, "GetStoredQuery returned a different ARN after tagging"

    _throttle_safe(lambda: cfg.delete_stored_query(QueryName=name))
    code, message = _error(lambda: cfg.list_tags_for_resource(ResourceArn=arn))
    # The run's ARN and account are replaced by placeholders, so the stable wording is compared whole.
    shape = message.replace(arn, "<arn>").replace(ctx.account, "<account>")
    got = (code, shape)
    assert got == ("ResourceNotFoundException", "Resource <arn> does not exist for account <account>"), (
        f"ListTagsForResource on the deleted query answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
