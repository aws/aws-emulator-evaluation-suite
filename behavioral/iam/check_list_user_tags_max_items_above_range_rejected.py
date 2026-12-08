"""list-user-tags-max-items-above-range-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-user-tags-max-items-above-range-rejected"
GROUP = "pagination"
SERVICES = ["iam"]

_USER_ARN = re.compile(r"^arn:aws[\w-]*:iam::\d{12}:user/.+$")
_PAGE_CAP = 1000


def _gone_ok(undo):
    """A cleanup that treats only NoSuchEntity as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _wait_budget(ctx) -> float:
    left = ctx.time_left()
    return 60.0 if left is None else max(10.0, min(90.0, left - 30.0))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListUserTags accepts MaxItems at its 1000 ceiling and refuses 1001 with ValidationError,
    so a page size is bounded by the documented range rather than clamped.
    """
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-utagcap-")
    wanted = {"sim2real": CHECK, "shelf": "upper"}
    created = iam.create_user(
        UserName=user, Tags=[{"Key": k, "Value": v} for k, v in wanted.items()]
    )["User"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_user(UserName=user)))
    assert _USER_ARN.match(created["Arn"]), f"CreateUser returned an Arn of unexpected shape: {created['Arn']!r}"

    deadline = time.monotonic() + _wait_budget(ctx)
    while True:
        visible = {t["Key"]: t["Value"] for t in iam.list_user_tags(UserName=user)["Tags"]}
        if visible == wanted:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"an unpaged ListUserTags never showed {wanted!r}; last {visible!r}")
        time.sleep(1)

    at_cap = iam.list_user_tags(UserName=user, MaxItems=_PAGE_CAP)
    got_tags = {t["Key"]: t["Value"] for t in at_cap["Tags"]}
    assert got_tags == wanted, f"MaxItems={_PAGE_CAP} listed {got_tags!r}, expected {wanted!r}"
    assert at_cap["IsTruncated"] is False, f"a page of {_PAGE_CAP} over two tags was truncated: {at_cap!r}"

    over = _PAGE_CAP + 1
    got = _refusal(lambda: iam.list_user_tags(UserName=user, MaxItems=over))
    expected = (
        "ValidationError",
        "1 validation error detected: Value at 'maxItems' failed to satisfy constraint: "
        f"Member must have value less than or equal to {_PAGE_CAP}",
    )
    assert got == expected, f"MaxItems={over} was answered with {got!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
