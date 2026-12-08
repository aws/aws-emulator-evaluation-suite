"""untagging-just-added-keys-restores-prior-tag-set."""

from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untagging-just-added-keys-restores-prior-tag-set"
GROUP = "tagging"
SERVICES = ["pinpoint-sms-voice-v2"]

_ARN = re.compile(r"^arn:aws[a-z-]*:sms-voice:[a-z0-9-]+:\d{12}:opt-out-list/[A-Za-z0-9_-]+$")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tag_map(client, arn):
    return {t["Key"]: t["Value"] for t in client.list_tags_for_resource(ResourceArn=arn)["Tags"]}


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Tagging an opt-out list with new keys and then untagging exactly those keys leaves the
    tag set it had before, while the keys it was created with keep their values throughout.
    """
    client = ctx.client("pinpoint-sms-voice-v2")
    name = ctx.unique_name("sim2real-ootags-")
    created_tags = {"sim2real": CHECK, "team": "billing"}

    made = client.create_opt_out_list(
        OptOutListName=name, Tags=[{"Key": k, "Value": v} for k, v in created_tags.items()]
    )
    ctx.on_cleanup(
        _teardown(
            lambda n=name: client.delete_opt_out_list(OptOutListName=n),
            "ResourceNotFoundException",
        )
    )
    arn = made["OptOutListArn"]
    assert _ARN.fullmatch(arn), f"OptOutListArn has an unexpected shape: {arn!r}"

    before = _tag_map(client, arn)
    assert before == created_tags, f"a new list lists tags {before!r}, expected {created_tags!r}"

    added = {"stage": "test", "owner": "platform-team"}
    client.tag_resource(ResourceArn=arn, Tags=[{"Key": k, "Value": v} for k, v in added.items()])
    during = _tag_map(client, arn)
    assert during == {**created_tags, **added}, (
        f"after tagging the list lists {during!r}, expected {({**created_tags, **added})!r}"
    )

    client.untag_resource(ResourceArn=arn, TagKeys=sorted(added))
    after = _tag_map(client, arn)
    assert after == before, f"after untagging the added keys the list lists {after!r}, not {before!r}"

    described = client.describe_opt_out_lists(OptOutListNames=[name])["OptOutLists"]
    assert [o["OptOutListArn"] for o in described] == [arn], (
        f"the tagged list no longer describes under its name: {len(described)} entries"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
