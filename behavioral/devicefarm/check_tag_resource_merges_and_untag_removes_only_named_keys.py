"""tag-resource-merges-and-untag-removes-only-named-keys."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-merges-and-untag-removes-only-named-keys"
GROUP = "tagging"
SERVICES = ["devicefarm"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tag_map(df, arn: str) -> dict:
    return {t["Key"]: t["Value"] for t in df.list_tags_for_resource(ResourceARN=arn)["Tags"]}


def _tags_become(ctx, df, arn: str, want: dict) -> dict:
    """Poll ListTagsForResource until it shows ``want``; a tag write may land after it returns."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30)))
    while True:
        got = _tag_map(df, arn)
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(1)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """TagResource merges into a project's tags, overwriting only the keys it sends; UntagResource
    removes only the named keys and ignores a key the project never held.

    Reference: https://docs.aws.amazon.com/devicefarm/latest/APIReference/API_TagResource.html
    """
    df = ctx.client("devicefarm")
    project_arn = df.create_project(name=ctx.unique_name("sim2real-dftag-proj-"))["project"]["arn"]
    ctx.on_cleanup(_teardown(lambda a=project_arn: df.delete_project(arn=a), "NotFoundException"))

    df.tag_resource(ResourceARN=project_arn, Tags=[
        {"Key": "sim2real", "Value": CHECK}, {"Key": "team", "Value": "alpha"},
        {"Key": "tier", "Value": "one"},
    ])
    first = {"sim2real": CHECK, "team": "alpha", "tier": "one"}
    got = _tags_become(ctx, df, project_arn, first)
    assert got == first, f"after the first TagResource the project listed {got!r}, expected {first!r}"

    df.tag_resource(ResourceARN=project_arn, Tags=[
        {"Key": "tier", "Value": "two"}, {"Key": "owner", "Value": "qa"},
    ])
    merged = {"sim2real": CHECK, "team": "alpha", "tier": "two", "owner": "qa"}
    got = _tags_become(ctx, df, project_arn, merged)
    assert got == merged, (
        f"a second TagResource left {got!r}: keys it did not send must stay, the key it sent "
        f"must take the new value; expected {merged!r}"
    )

    df.untag_resource(ResourceARN=project_arn, TagKeys=["team", "never-set"])
    remaining = {"sim2real": CHECK, "tier": "two", "owner": "qa"}
    got = _tags_become(ctx, df, project_arn, remaining)
    assert got == remaining, (
        f"UntagResource of team and an unset key left {got!r}, expected {remaining!r}"
    )



if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
