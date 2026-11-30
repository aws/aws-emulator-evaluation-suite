"""untag-resource-fifty-one-tag-keys-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resource-fifty-one-tag-keys-rejected"
GROUP = "tagging-limits"
SERVICES = ["logs"]

_NO_LOCAL_VALIDATION = Config(parameter_validation=False)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _drop_group(logs, name: str) -> None:
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _tag_map(logs, arn: str) -> dict:
    return logs.list_tags_for_resource(resourceArn=arn)["tags"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UntagResource takes at most 50 tag keys: a 51-key request is refused and removes nothing,
    an empty list is refused too, and exactly 50 keys strip every listed tag.
    """
    logs = ctx.client("logs", config=_NO_LOCAL_VALIDATION)
    group = ctx.unique_name("sim2real-untag-cap-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_group(logs, group))
    arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}"

    keys = [f"cap-{i:02d}" for i in range(49)]
    logs.tag_resource(resourceArn=arn, tags={k: "v" for k in keys})
    held = set(keys) | {"sim2real"}
    before = _tag_map(logs, arn)
    assert set(before) == held, f"tags after TagResource were {sorted(before)!r}"

    over = sorted(held) + ["cap-extra"]
    got = _refusal(lambda: logs.untag_resource(resourceArn=arn, tagKeys=over))
    assert got == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'tagKeys' failed to satisfy constraint: "
        "Member must have length less than or equal to 50",
    ), f"51 tag keys gave {got!r}"
    after_refusal = _tag_map(logs, arn)
    assert set(after_refusal) == held, (
        f"the refused untag still changed the tags: {sorted(held - set(after_refusal))!r} gone"
    )

    empty = _refusal(lambda: logs.untag_resource(resourceArn=arn, tagKeys=[]))
    assert empty == ("InvalidParameterException", "No tag keys provided."), (
        f"an empty tagKeys list gave {empty!r}"
    )
    after_empty = _tag_map(logs, arn)
    assert set(after_empty) == held, f"an empty tagKeys list changed tags to {sorted(after_empty)!r}"

    logs.untag_resource(resourceArn=arn, tagKeys=sorted(held))
    after_fifty = _tag_map(logs, arn)
    assert after_fifty == {}, f"50 tag keys left {sorted(after_fifty)!r} on the log group"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
