"""untag-resource-drops-the-secret-from-a-tag-key-filtered-list-secrets."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'untag-resource-drops-the-secret-from-a-tag-key-filtered-list-secrets'
GROUP = 'tagging'
SERVICES = ['secretsmanager']


def _purge(sm, secret_id):
    """Force-delete one secret; not-found means it is already gone."""

    def undo() -> None:
        try:
            sm.delete_secret(SecretId=secret_id, ForceDeleteWithoutRecovery=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _listed_by_key(sm, key):
    """ARNs ListSecrets returns for the tag-key filter ``key``, across every page."""
    pages = sm.get_paginator("list_secrets").paginate(Filters=[{"Key": "tag-key", "Values": [key]}])
    return {s["ARN"] for page in pages for s in page["SecretList"]}


def _listing_until(sm, key, predicate, awaited, budget_s=90.0):
    """Poll the tag-key listing until ``predicate(arns)`` holds; raises naming ``awaited`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        arns = _listed_by_key(sm, key)
        if predicate(arns):
            return arns
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListSecrets tag-key filter did not converge to {awaited} within {budget_s}s "
                f"({len(arns)} listed)"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Removing a tag with UntagResource drops that secret from ListSecrets' tag-key filter while a
    sibling keeping the tag stays listed, and untagging a key the secret lacks changes nothing.

    Reference: https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_UntagResource.html
    Reference: https://docs.aws.amazon.com/secretsmanager/latest/userguide/manage_search-secret.html
    """
    sm = ctx.client("secretsmanager")
    key = ctx.unique_name("costcode-")
    arns = []
    for role in ("untagged", "kept"):
        name = ctx.unique_name(f"sim2real-behav-untaglist-{role}-")
        made = sm.create_secret(
            Name=name, SecretString=role,
            Tags=[{"Key": "sim2real", "Value": "untaglist"}, {"Key": key, "Value": "4410"}],
        )
        ctx.on_cleanup(_purge(sm, made["ARN"]))
        arns.append(made["ARN"])
    target, sibling = arns

    listed = _listing_until(sm, key, lambda a: {target, sibling} <= a, "both tagged secrets listed")
    assert listed == {target, sibling}, (
        f"the tag-key filter listed {len(listed)} secret(s), expected exactly the two tagged ones"
    )

    sm.untag_resource(SecretId=target, TagKeys=[f"{key}-absent"])
    unchanged = {t["Key"]: t["Value"] for t in sm.describe_secret(SecretId=target).get("Tags", [])}
    assert unchanged == {"sim2real": "untaglist", key: "4410"}, (
        f"untagging a key the secret lacks changed its tags to {unchanged!r}"
    )

    sm.untag_resource(SecretId=target, TagKeys=[key])
    after = _listing_until(sm, key, lambda a: target not in a, "the untagged secret dropped")
    assert after == {sibling}, (
        f"after UntagResource the filter listed the untagged secret: {target in after!r}, "
        f"the sibling: {sibling in after!r}, {len(after)} in all"
    )

    remaining = {t["Key"]: t["Value"] for t in sm.describe_secret(SecretId=target).get("Tags", [])}
    assert remaining == {"sim2real": "untaglist"}, f"the untagged secret now carries {remaining!r}"
    value = sm.get_secret_value(SecretId=target)["SecretString"]
    assert value == "untagged", f"untagging changed the secret's value to {value!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
