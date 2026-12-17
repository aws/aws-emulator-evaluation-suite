"""untag-resource-restores-prior-tag-set."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resource-restores-prior-tag-set"
GROUP = "tagging"
SERVICES = ["b2bi"]


def _tag_map(b2bi, arn: str) -> dict:
    return {t["Key"]: t["Value"] for t in b2bi.list_tags_for_resource(ResourceARN=arn)["Tags"]}


def _settle(b2bi, arn: str, want: dict) -> dict:
    """Poll ListTagsForResource until it equals ``want``; raise with the last answer."""
    deadline = time.monotonic() + 60
    while True:
        seen = _tag_map(b2bi, arn)
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"tags on the transformer are {seen!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Untagging exactly the keys TagResource just added leaves a transformer with the tag
    set it was created with, values included; the creation tags are never dropped."""
    b2bi = ctx.client("b2bi")
    original = {"sim2real": "untag-restores", "cost-center": "edi-inbound"}
    made = b2bi.create_transformer(
        name=ctx.unique_name("sim2real-b2bi-ut-"),
        inputConversion={
            "fromFormat": "X12",
            "formatOptions": {"x12": {"transactionSet": "X12_856", "version": "VERSION_4030"}},
        },
        mapping={"templateLanguage": "JSONATA", "template": "$"},
        tags=[{"Key": k, "Value": v} for k, v in original.items()],
    )
    tid = made["transformerId"]

    def _delete() -> None:
        try:
            b2bi.delete_transformer(transformerId=tid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_delete)
    arn = made["transformerArn"]
    arn_form = rf"arn:[^:]+:b2bi:{re.escape(ctx.region)}:{ctx.account}:transformer/{re.escape(tid)}"
    assert re.fullmatch(arn_form, arn), f"transformerArn {arn!r} does not name transformer {tid!r} here"

    before = _settle(b2bi, arn, original)

    added = {"stage": "pilot", "owner": "integration-team"}
    b2bi.tag_resource(ResourceARN=arn, Tags=[{"Key": k, "Value": v} for k, v in added.items()])
    _settle(b2bi, arn, {**before, **added})

    b2bi.untag_resource(ResourceARN=arn, TagKeys=sorted(added))
    after = _settle(b2bi, arn, before)
    assert after == original, f"after untagging the added keys the tags are {after!r}, not {original!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
