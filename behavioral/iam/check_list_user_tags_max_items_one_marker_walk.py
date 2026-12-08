"""list-user-tags-max-items-one-marker-walk."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-user-tags-max-items-one-marker-walk"
GROUP = "pagination"
SERVICES = ["iam"]

_USER_ARN = re.compile(r"^arn:aws[\w-]*:iam::\d{12}:user/.+$")


def _drop_user(iam, name: str):
    def undo() -> None:
        try:
            iam.delete_user(UserName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    return undo


def _wait_budget(ctx) -> float:
    left = ctx.time_left()
    return 60.0 if left is None else max(10.0, min(90.0, left - 30.0))


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListUserTags at MaxItems=1 over a user holding two tags returns one tag per page, a Marker
    that resumes the listing, and a last page without one: each tag once, both tags in all.
    """
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-utagpg-")
    wanted = {"sim2real": CHECK, "tier": "pager"}

    created = iam.create_user(
        UserName=user, Tags=[{"Key": k, "Value": v} for k, v in wanted.items()]
    )["User"]
    ctx.on_cleanup(_drop_user(iam, user))
    assert _USER_ARN.match(created["Arn"]), f"CreateUser returned an Arn of unexpected shape: {created['Arn']!r}"

    deadline = time.monotonic() + _wait_budget(ctx)
    while True:
        full = {t["Key"]: t["Value"] for t in iam.list_user_tags(UserName=user)["Tags"]}
        if full == wanted:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"an unpaged ListUserTags never showed {wanted!r}; last read {full!r}")
        time.sleep(1)

    first = iam.list_user_tags(UserName=user, MaxItems=1)
    assert len(first["Tags"]) == 1, f"a truncated MaxItems=1 page returned {len(first['Tags'])} tags: {first['Tags']!r}"
    assert first["IsTruncated"] is True, f"first page of two tags was not truncated: {first!r}"
    assert first.get("Marker"), f"a truncated first page carried no Marker: {first!r}"

    seen = [(t["Key"], t["Value"]) for t in first["Tags"]]
    marker = first["Marker"]
    pages = 1
    while True:
        page = iam.list_user_tags(UserName=user, MaxItems=1, Marker=marker)
        pages += 1
        held = len(page["Tags"])
        if page["IsTruncated"]:
            assert held == 1, f"truncated page {pages} returned {held} tags at MaxItems=1"
        else:
            assert held <= 1, f"last page {pages} returned {held} tags at MaxItems=1"
        seen.extend((t["Key"], t["Value"]) for t in page["Tags"])
        if not page["IsTruncated"]:
            assert "Marker" not in page, f"the last page still carried a Marker: {page!r}"
            break
        assert page.get("Marker"), f"truncated page {pages} carried no Marker: {page!r}"
        marker = page["Marker"]
        assert pages < 6, f"two tags at MaxItems=1 still truncated after {pages} pages: {seen!r}"

    keys = [k for k, _ in seen]
    assert len(keys) == len(set(keys)), f"a tag appeared on more than one page: {keys!r}"
    assert dict(seen) == wanted, f"the pages together held {dict(seen)!r}, expected {wanted!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
