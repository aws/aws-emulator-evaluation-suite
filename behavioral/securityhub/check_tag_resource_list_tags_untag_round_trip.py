"""tag-resource-list-tags-untag-round-trip."""
from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "tag-resource-list-tags-untag-round-trip"
GROUP = "data-plane"
SERVICES = ["securityhub"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control", "resource:account-singleton:securityhub")
def run(ctx) -> None:
    """TagResource/ListTagsForResource/UntagResource round-trip a tag on the Security Hub `Hub` resource."""
    sh = ctx.client("securityhub")
    _ensure_hub_enabled(ctx, sh)
    account_id = ctx.client("sts").get_caller_identity()["Account"]
    hub_arn = f"arn:aws:securityhub:{ctx.region}:{account_id}:hub/default"

    key = "sim2real-tag-key"
    value = ctx.unique_name("sim2real-tag-value-")
    sh.tag_resource(ResourceArn=hub_arn, Tags={key: value})
    ctx.on_cleanup(lambda: _untag_ignore(sh, hub_arn, key))

    tags = sh.list_tags_for_resource(ResourceArn=hub_arn)["Tags"]
    assert tags.get(key) == value, f"expected tag {key}={value!r} on hub, got {tags.get(key)!r}"

    sh.untag_resource(ResourceArn=hub_arn, TagKeys=[key])
    tags_after = sh.list_tags_for_resource(ResourceArn=hub_arn)["Tags"]
    assert key not in tags_after, f"expected {key} removed after UntagResource, still present: {tags_after!r}"


def _ensure_hub_enabled(ctx, sh):
    """Enable Security Hub for this check. When this call is what turned the hub on, cleanup
    turns it back off, so the account's hub subscription ends in the state it started in."""
    from botocore.exceptions import ClientError

    try:
        sh.enable_security_hub(EnableDefaultStandards=False)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceConflictException":
            raise
        return
    ctx.on_cleanup(lambda: _disable_hub(sh))


def _untag_ignore(sh, arn, key):
    try:
        sh.untag_resource(ResourceArn=arn, TagKeys=[key])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _disable_hub(sh):
    """Turn the hub off, then let its teardown settle: a hub enabled again within a second or two
    of a disable can answer its first imports as unsubscribed, or drop them."""
    sh.disable_security_hub()
    # fixed-wait: DisableSecurityHub reports no completion; this settles the teardown, not a graded time
    time.sleep(10)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

