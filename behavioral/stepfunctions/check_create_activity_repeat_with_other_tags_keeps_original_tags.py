"""create-activity-repeat-with-other-tags-keeps-original-tags."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-activity-repeat-with-other-tags-keeps-original-tags"
GROUP = "activities"
SERVICES = ["stepfunctions"]

_FIRST = {"sim2real": CHECK, "batch": "first"}
_SECOND = {"sim2real": CHECK, "batch": "second", "shift": "night"}


def _as_list(d: dict) -> list[dict]:
    return [{"key": k, "value": v} for k, v in d.items()]


def _tag_map(sfn, arn: str) -> dict:
    return {t["key"]: t["value"] for t in sfn.list_tags_for_resource(resourceArn=arn)["tags"]}


def _settle(read, want, what: str, budget_s: float = 60.0) -> float:
    """Seconds until ``read()`` equals ``want``; raises quoting the last read if it never does."""
    start = time.monotonic()
    while True:
        got = read()
        if got == want:
            return time.monotonic() - start
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"{what}: still {got!r} after {budget_s:.0f} s, expected {want!r}")
        time.sleep(1)


def _delete_quietly(sfn, arn: str) -> None:
    try:
        sfn.delete_activity(activityArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ActivityDoesNotExist":
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateActivity is idempotent on the name: repeating it with other tags returns the same
    activity and leaves its first tags in place, yet once the activity is deleted the same
    request creates a new one carrying the new tags.
    """
    sfn = ctx.client("stepfunctions")
    name = ctx.unique_name("sim2real-actidem-")
    want_arn = f"arn:aws:states:{ctx.region}:{ctx.account}:activity:{name}"

    begun = time.monotonic()
    first = sfn.create_activity(name=name, tags=_as_list(_FIRST))
    ctx.on_cleanup(lambda: _delete_quietly(sfn, want_arn))
    assert first["activityArn"] == want_arn, f"first create returned {first['activityArn']!r}"
    _settle(lambda: _tag_map(sfn, want_arn), _FIRST, "tags after the first create")
    latency = time.monotonic() - begun

    again = sfn.create_activity(name=name, tags=_as_list(_SECOND))
    assert again["activityArn"] == want_arn, (
        f"the repeated create returned {again['activityArn']!r}, not the existing activity"
    )
    assert again["creationDate"] == first["creationDate"], (
        f"the repeated create reported creationDate {again['creationDate']!r}, "
        f"not the original {first['creationDate']!r}"
    )

    # The repeat is a no-op on tags: hold that for three times the first create's measured
    # tag latency (at least 10 s), so a late write of the new tags is still seen.
    hold_until = time.monotonic() + max(10.0, 3 * latency)
    while True:
        seen = _tag_map(sfn, want_arn)
        assert seen == _FIRST, f"tags became {seen!r} after the repeated create, expected {_FIRST!r}"
        if time.monotonic() >= hold_until:
            break
        time.sleep(2)
    described = sfn.describe_activity(activityArn=want_arn)
    assert described["creationDate"] == first["creationDate"], (
        f"DescribeActivity creationDate {described['creationDate']!r} differs from the first create"
    )

    sfn.delete_activity(activityArn=want_arn)
    deadline = time.monotonic() + 60
    while True:
        try:
            sfn.describe_activity(activityArn=want_arn)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            message = exc.response["Error"].get("Message", "")
            assert code == "ActivityDoesNotExist", f"describe after delete gave code {code!r}"
            assert (message.startswith("Activity Does Not Exist: '")
                    and message.endswith(f":activity:{name}'")), (
                f"describe after delete gave message {message!r}, which does not name the activity"
            )
            break
        if time.monotonic() > deadline:
            raise AssertionError("the deleted activity was still described after 60 s")
        time.sleep(1)

    reborn = sfn.create_activity(name=name, tags=_as_list(_SECOND))
    assert reborn["activityArn"] == want_arn, f"re-create returned {reborn['activityArn']!r}"
    assert reborn["creationDate"] > first["creationDate"], (
        f"re-create creationDate {reborn['creationDate']!r} is not after the deleted one's "
        f"{first['creationDate']!r}"
    )
    _settle(lambda: _tag_map(sfn, want_arn), _SECOND, "tags after re-creating the deleted name")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
