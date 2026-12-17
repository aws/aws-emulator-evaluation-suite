"""tag-resource-adds-tags-listed-with-values."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-adds-tags-listed-with-values"
GROUP = "tagging"
SERVICES = ["cloudextensions"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tags_until(cx, arn: str, ok, what: str, ctx) -> dict:
    """Poll ListTagsForResource on ``arn`` until ``ok(tags)``; raise naming ``what`` if never."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(60.0, max(left - 20, 5.0)) if left is not None else 60.0)
    while True:
        seen = cx.list_tags_for_resource(resourceArn=arn).get("tags") or {}
        if ok(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}; the last listing held {seen!r}")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Tags added to a profile by TagResource are listed beside its create-time tag, each with
    its own value (an empty one included), and UntagResource drops only the key it names.
    """
    cx = ctx.client("cloudextensions")
    name = ctx.unique_name("sim2real-cx-")

    made = cx.create_profile(name=name, tags={"sim2real": CHECK})
    pid, arn = made["id"], made["arn"]
    ctx.on_cleanup(
        _teardown(lambda p=pid: cx.delete_profile(identifier=p), "ResourceNotFoundException")
    )
    assert re.match(r"^[a-z0-9]{10,63}$", pid), f"profile id has shape {pid!r}"
    assert re.match(
        rf"^arn:aws[a-z-]*:cloudextensions:{re.escape(ctx.region)}:{ctx.account}:[a-z]+/\S+$", arn
    ), f"profile ARN has shape {arn!r}"

    _tags_until(
        cx, arn, lambda t: t.get("sim2real") == CHECK, "the create-time tag was never listed", ctx
    )

    added = {"team": "payments-core", "cost-centre": "cc-4417", "reviewed": ""}
    cx.tag_resource(resourceArn=arn, tags=added)

    listed = _tags_until(
        cx,
        arn,
        lambda t: all(k in t for k in added),
        "the keys TagResource added were never all listed",
        ctx,
    )
    for key, value in added.items():
        assert listed[key] == value, f"tag {key!r} listed with {listed[key]!r}, expected {value!r}"
    assert listed.get("sim2real") == CHECK, (
        f"the create-time tag changed to {listed.get('sim2real')!r} after TagResource"
    )
    assert set(listed) == set(added) | {"sim2real"}, f"listing holds keys {sorted(listed)!r}"

    cx.untag_resource(resourceArn=arn, tagKeys=["cost-centre"])
    after = _tags_until(
        cx,
        arn,
        lambda t: "cost-centre" not in t,
        "the untagged key was still listed",
        ctx,
    )
    assert after == {"sim2real": CHECK, "team": "payments-core", "reviewed": ""}, (
        f"after UntagResource the profile lists {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
