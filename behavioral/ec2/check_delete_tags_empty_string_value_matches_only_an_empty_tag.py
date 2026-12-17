"""delete-tags-empty-string-value-matches-only-an-empty-tag."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-tags-empty-string-value-matches-only-an-empty-tag"
GROUP = "tagging"
SERVICES = ["ec2"]

_BLANK = "sim2real-blank-valued"
_FILLED = "sim2real-filled-valued"
_MARKER = "sim2real"


def _teardown(undo, *not_found: str):
    """A cleanup running undo(); only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tag_map(ec2, resource_id: str) -> dict:
    """Key -> Value for every tag DescribeTags lists on resource_id, all pages."""
    out = {}
    pages = ec2.get_paginator("describe_tags").paginate(
        Filters=[{"Name": "resource-id", "Values": [resource_id]}]
    )
    for page in pages:
        for t in page["Tags"]:
            out[t["Key"]] = t["Value"]
    return out


def _until(ec2, resource_id: str, done, what: str, budget_s: float = 60.0) -> dict:
    """Poll the resource's tags until done(tags) holds; raise naming what never happened."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _tag_map(ec2, resource_id)
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} within {budget_s}s; tags were {seen!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteTags given a key with an empty-string value removes that key only where its value
    is empty, and a key given without a value removes the tag whatever its value.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DeleteTags.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-behav-emptytag-")

    created = ec2.create_key_pair(
        KeyName=name,
        KeyType="ed25519",
        TagSpecifications=[{
            "ResourceType": "key-pair",
            "Tags": [
                {"Key": _MARKER, "Value": "1"},
                {"Key": _BLANK, "Value": ""},
                {"Key": _FILLED, "Value": "kept"},
            ],
        }],
    )
    key_id = created["KeyPairId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_key_pair(KeyPairId=key_id), "InvalidKeyPair.NotFound"))

    start = _until(
        ec2, key_id, lambda s: _BLANK in s and _FILLED in s, "the tags set at create did not appear"
    )
    assert start[_BLANK] == "" and start[_FILLED] == "kept", (
        f"tags set at create read back as {start!r}"
    )

    # One request names both keys with an empty value: only the empty-valued tag matches.
    ec2.delete_tags(
        Resources=[key_id],
        Tags=[{"Key": _BLANK, "Value": ""}, {"Key": _FILLED, "Value": ""}],
    )
    after_empty = _until(
        ec2, key_id, lambda s: _BLANK not in s, "the empty-valued tag was not deleted"
    )
    assert after_empty.get(_FILLED) == "kept", (
        f"an empty-string value deleted or changed a non-empty tag: {after_empty!r}"
    )
    assert after_empty.get(_MARKER) == "1", f"an unnamed tag changed: {after_empty!r}"

    ec2.delete_tags(Resources=[key_id], Tags=[{"Key": _FILLED}])
    final = _until(
        ec2, key_id, lambda s: _FILLED not in s, "a key given without a value was not deleted"
    )
    assert final == {_MARKER: "1"}, f"after both deletes the tags were {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
