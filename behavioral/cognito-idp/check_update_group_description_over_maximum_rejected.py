"""update-group-description-over-maximum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-group-description-over-maximum-rejected"
GROUP = "group-validation"
SERVICES = ["cognito-idp"]

_MAX = 2048


def _guarded(undo, *gone: str):
    """Run ``undo``; only the listed not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"call was accepted but should have been refused: {out!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateGroup refuses a description one character over 2048 and leaves the stored description
    as it was; a description of exactly 2048 characters replaces it in full.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-grpdesc-"),
        UserPoolTier="LITE",
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_guarded(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))

    group = ctx.unique_name("editors-")
    idp.create_group(UserPoolId=pool_id, GroupName=group, Description="initial editors", Precedence=7)
    ctx.on_cleanup(
        _guarded(lambda: idp.delete_group(UserPoolId=pool_id, GroupName=group), "ResourceNotFoundException")
    )

    over = "".join(chr(ord("a") + i % 26) for i in range(_MAX + 1))
    got = _refusal(lambda: idp.update_group(UserPoolId=pool_id, GroupName=group, Description=over))
    want = (
        "InvalidParameterException",
        f"1 validation error detected: Value '{over}' at 'description' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_MAX}",
    )
    assert got == want, f"{_MAX + 1}-character description: expected {want!r}, got {got!r}"

    held = idp.get_group(UserPoolId=pool_id, GroupName=group)["Group"]
    assert (held.get("Description"), held.get("Precedence")) == ("initial editors", 7), (
        f"group after the refused update: description {held.get('Description')!r}, "
        f"precedence {held.get('Precedence')!r}; expected 'initial editors' and 7"
    )

    at_max = over[:_MAX]
    idp.update_group(UserPoolId=pool_id, GroupName=group, Description=at_max)
    stored = idp.get_group(UserPoolId=pool_id, GroupName=group)["Group"].get("Description", "")
    assert stored == at_max, (
        f"stored description has length {len(stored)} and ends {stored[-12:]!r}; "
        f"expected the {_MAX}-character value ending {at_max[-12:]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
