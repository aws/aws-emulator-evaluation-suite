"""tag-resource-beyond-fifty-tags-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-beyond-fifty-tags-rejected"
GROUP = "tagging"
SERVICES = ["devicefarm"]

_MAX_TAGS = 50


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the tag write to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A project holds at most 50 tags: a tag write that would add a 51st key is refused with
    TooManyTagsException and changes nothing, while overwriting a held key still succeeds.

    Reference: https://docs.aws.amazon.com/devicefarm/latest/APIReference/API_TagResource.html
    """
    df = ctx.client("devicefarm")
    project_arn = df.create_project(name=ctx.unique_name("sim2real-dftagmax-proj-"))["project"]["arn"]
    ctx.on_cleanup(_teardown(lambda a=project_arn: df.delete_project(arn=a), "NotFoundException"))

    full = {"sim2real": CHECK}
    full.update({f"k{i:02d}": f"v{i}" for i in range(1, _MAX_TAGS)})
    df.tag_resource(ResourceARN=project_arn, Tags=[{"Key": k, "Value": v} for k, v in full.items()])
    got = _tags_become(ctx, df, project_arn, full)
    assert got == full, f"the {_MAX_TAGS}-tag write listed {len(got)} tags, expected {len(full)}"

    refused = _refusal(lambda: df.tag_resource(
        ResourceARN=project_arn, Tags=[{"Key": "one-more", "Value": "x"}]))
    assert refused == (
        "TooManyTagsException",
        f"The resultant tag set must not have more than {_MAX_TAGS} user tags.",
    ), (
        f"a {_MAX_TAGS + 1}st tag key was refused with {refused!r}"
    )

    df.tag_resource(ResourceARN=project_arn, Tags=[{"Key": "k01", "Value": "rewritten"}])
    full["k01"] = "rewritten"
    got = _tags_become(ctx, df, project_arn, full)
    assert got == full and len(got) == _MAX_TAGS, (
        f"after the refused 51st key and an overwrite at the limit, k01={got.get('k01')!r}, "
        f"{len(got)} tags, one-more present: {'one-more' in got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
