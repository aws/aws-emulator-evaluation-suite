"""untag-resource-tag-key-length-bound-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resource-tag-key-length-bound-rejected"
GROUP = "tagging"
SERVICES = ["cognito-idp"]

_LIMIT = 128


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _key_constraint(keys: list[str]) -> str:
    """The validation message for a TagKeys list holding a member outside 1..128 characters."""
    return (
        f"1 validation error detected: Value '[{', '.join(keys)}]' at 'tagKeys' failed to satisfy "
        f"constraint: Member must satisfy constraint: [Member must have length less than or equal "
        f"to {_LIMIT}, Member must have length greater than or equal to 1]"
    )


def _tags_until(idp, arn: str, want: dict, budget_s: float = 30.0) -> dict:
    """The pool's tags once they equal ``want``; raises with the last read when they never do."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = idp.list_tags_for_resource(ResourceArn=arn).get("Tags", {})
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the pool's tag keys stayed {sorted(seen)!r}, expected {sorted(want)!r}"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UntagResource removes a 128-character tag key, but refuses a TagKeys list holding a key of
    129 or 0 characters as a whole, so a legal key sent beside it stays on the pool.
    """
    idp = ctx.client("cognito-idp")
    unchecked = ctx.client("cognito-idp", config=Config(parameter_validation=False))

    long_key = "t" * _LIMIT
    original = {"sim2real": CHECK, long_key: "upper-bound", "retained": "yes"}
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-untagbound-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags=original,
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    arn = pool["Arn"]
    _tags_until(idp, arn, original)

    too_long = "t" * (_LIMIT + 1)
    for keys in ([too_long], [long_key, too_long], [long_key, ""]):
        got = _refusal(lambda k=keys: unchecked.untag_resource(ResourceArn=arn, TagKeys=k))
        want = ("InvalidParameterException", _key_constraint(keys))
        assert got == want, (
            f"untagging keys of lengths {[len(k) for k in keys]} gave {got[0]!r}, "
            f"{len(got[1])} chars: {got[1][:120]!r}...{got[1][-120:]!r}"
        )

    still = idp.list_tags_for_resource(ResourceArn=arn).get("Tags", {})
    assert still == original, (
        f"after refused untags the pool carries keys {sorted(len(k) for k in still)!r} "
        f"(by length), expected {sorted(len(k) for k in original)!r}"
    )

    idp.untag_resource(ResourceArn=arn, TagKeys=[long_key])
    left = _tags_until(idp, arn, {"sim2real": CHECK, "retained": "yes"})
    assert long_key not in left, f"the {_LIMIT}-character key survived its untag: {sorted(left)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
