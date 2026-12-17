"""untag-resource-restores-tag-set-listed-before."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resource-restores-tag-set-listed-before"
GROUP = "control-plane"
SERVICES = ["verifiedpermissions"]


def _delete_store(avp, store_id: str) -> None:
    try:
        avp.delete_policy_store(policyStoreId=store_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _tags_until(read, wanted: dict, where: str, budget_s: float = 60.0) -> dict:
    """Poll ``read()`` until it returns ``wanted``; tag writes are eventually consistent."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == wanted:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{where} never read {wanted!r}; last read {got!r}")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """After TagResource adds keys to a policy store, UntagResource of exactly those keys
    returns ListTagsForResource and GetPolicyStore(tags) to the tag set read before, values intact.
    """
    avp = ctx.client("verifiedpermissions")
    initial = {"sim2real": CHECK, "tier": "base value"}
    created = avp.create_policy_store(
        validationSettings={"mode": "OFF"},
        description=ctx.unique_name("untag-"),
        tags=initial,
    )
    store_id, arn = created["policyStoreId"], created["arn"]
    ctx.on_cleanup(lambda sid=store_id: _delete_store(avp, sid))
    assert re.fullmatch(
        rf"arn:[^:]+:verifiedpermissions::{ctx.account}:policy-store/{re.escape(store_id)}", arn
    ), f"policy store ARN has an unexpected form: {arn!r}"

    def listed() -> dict:
        return avp.list_tags_for_resource(resourceArn=arn).get("tags", {})

    def on_store() -> dict:
        return avp.get_policy_store(policyStoreId=store_id, tags=True).get("tags", {})

    before = _tags_until(listed, initial, "ListTagsForResource before tagging")

    added = {"review": "pending", "owner-team": "ledger"}
    avp.tag_resource(resourceArn=arn, tags=added)
    _tags_until(listed, {**before, **added}, "ListTagsForResource after TagResource")
    _tags_until(on_store, {**before, **added}, "GetPolicyStore(tags) after TagResource")

    avp.untag_resource(resourceArn=arn, tagKeys=sorted(added))
    after = _tags_until(listed, before, "ListTagsForResource after UntagResource")
    assert after["tier"] == "base value", f"the pre-existing tag's value changed to {after.get('tier')!r}"
    restored = _tags_until(on_store, before, "GetPolicyStore(tags) after UntagResource")
    assert restored == after, f"GetPolicyStore tags {restored!r} differ from ListTagsForResource {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
