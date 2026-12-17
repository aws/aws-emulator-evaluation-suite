"""deleted-configuration-tags-refused."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-configuration-tags-refused"
GROUP = "state"
SERVICES = ["mq"]


def _refused(fn) -> tuple[int, str, str]:
    """The (HTTP status, code, message) ``fn`` is refused with; a success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {sorted(answer)!r}")


def _drop_unless_gone(mq, config_id: str):
    """Cleanup deleting the configuration; only NotFoundException counts as already gone."""

    def undo() -> None:
        try:
            mq.delete_configuration(ConfigurationId=config_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once a configuration is deleted, CreateTags and DeleteTags on its ARN are refused with
    BadRequestException naming the ARN, and ListTags on it answers an empty tag map.
    """
    mq = ctx.client("mq")
    name = ctx.unique_name("sim2real-mqgone-")
    kept = {"stage": "review"}

    made = mq.create_configuration(EngineType="ACTIVEMQ", Name=name, Tags=kept)
    config_id = made["Id"]
    ctx.on_cleanup(_drop_unless_gone(mq, config_id))
    assert re.fullmatch(r"c-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", config_id), (
        f"configuration Id has an unexpected shape ({len(config_id)} characters)"
    )
    arn = made["Arn"]
    assert re.fullmatch(
        rf"arn:[^:]+:mq:{re.escape(ctx.region)}:{ctx.account}:configuration:{re.escape(config_id)}", arn
    ), "configuration ARN does not name this Region, account and Id"

    mq.create_tags(ResourceArn=arn, Tags={"tier": "live"})
    live = mq.list_tags(ResourceArn=arn)["Tags"]
    assert live == {**kept, "tier": "live"}, f"a live configuration lists tags {live!r}"

    mq.delete_configuration(ConfigurationId=config_id)
    gone = _refused(lambda: mq.describe_configuration(ConfigurationId=config_id))
    assert gone == (404, "NotFoundException", f"Configuration ID [{config_id}] can't be found. Make sure it exists."), (
        f"DescribeConfiguration after delete answered {gone[:2]!r}"
    )

    want = (400, "BadRequestException", f"The resource name (ARN) [{arn}] does not exist")
    added = _refused(lambda: mq.create_tags(ResourceArn=arn, Tags={"late": "added"}))
    assert added == want, f"CreateTags on the deleted configuration answered {added[:2]!r}"
    removed = _refused(lambda: mq.delete_tags(ResourceArn=arn, TagKeys=sorted(kept)))
    assert removed == want, f"DeleteTags on the deleted configuration answered {removed[:2]!r}"

    after = mq.list_tags(ResourceArn=arn)["Tags"]
    assert after == {}, f"ListTags on the deleted configuration answered {after!r}, expected no tags"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
