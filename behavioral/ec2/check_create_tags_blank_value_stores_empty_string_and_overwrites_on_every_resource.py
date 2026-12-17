"""create-tags-blank-value-stores-empty-string-and-overwrites-on-every-resource."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-tags-blank-value-stores-empty-string-and-overwrites-on-every-resource"
GROUP = "tagging"
SERVICES = ["ec2"]

_EXPLICIT = "explicit-blank"
_CLEARED = "cleared-later"


def _teardown(undo, *not_found: str):
    """Run ``undo``; a failed delete raises unless the code says the key pair is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tags_by_resource(ec2, ids: list[str]) -> dict[str, dict[str, str]]:
    found: dict[str, dict[str, str]] = {i: {} for i in ids}
    pages = ec2.get_paginator("describe_tags").paginate(
        Filters=[{"Name": "resource-id", "Values": ids}])
    for page in pages:
        for t in page["Tags"]:
            found[t["ResourceId"]][t["Key"]] = t["Value"]
    return found


def _key_ids_matching(ec2, ids: list[str], key: str, value: str) -> set[str]:
    pairs = ec2.describe_key_pairs(
        KeyPairIds=ids, Filters=[{"Name": f"tag:{key}", "Values": [value]}])["KeyPairs"]
    return {p["KeyPairId"] for p in pairs}


def _embedded_tags(ec2, ids: list[str]) -> dict[str, dict[str, str]]:
    pairs = ec2.describe_key_pairs(KeyPairIds=ids)["KeyPairs"]
    return {p["KeyPairId"]: {t["Key"]: t["Value"] for t in p.get("Tags", [])} for p in pairs}


def _until(read, done, what: str, budget_s: float = 60.0):
    """Poll ``read`` until ``done`` holds; tag reads converge after the write."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateTags stores a tag given Value "" as an empty string on every listed resource, and a
    blank value overwrites a non-empty one, so tag filters match "" and no longer the old value.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateTags.html
    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/Using_Tags.html
    """
    ec2 = ctx.client("ec2")
    base = ctx.unique_name("sim2real-blanktag-")

    ids: list[str] = []
    for n, start in enumerate(("filled", "other")):
        made = ec2.create_key_pair(
            KeyName=f"{base}-{n}", KeyType="ed25519",
            TagSpecifications=[{"ResourceType": "key-pair", "Tags": [
                {"Key": "sim2real", "Value": CHECK}, {"Key": _CLEARED, "Value": start}]}],
        )
        key_id = made["KeyPairId"]
        ctx.on_cleanup(_teardown(lambda k=key_id: ec2.delete_key_pair(KeyPairId=k),
                                 "InvalidKeyPair.NotFound"))
        assert key_id.startswith("key-") and len(key_id) > 4, f"key pair id was {key_id!r}"
        ids.append(key_id)

    before = _until(lambda: _key_ids_matching(ec2, ids, _CLEARED, "filled"),
                    lambda s: s == {ids[0]}, "the tag set at create did not become filterable")
    assert before == {ids[0]}, f"tag:{_CLEARED}=filled matched {sorted(before)!r}"

    ec2.create_tags(Resources=ids, Tags=[
        {"Key": _EXPLICIT, "Value": ""},
        {"Key": _CLEARED, "Value": ""},
    ])

    want = {"sim2real": CHECK, _EXPLICIT: "", _CLEARED: ""}
    read = _until(lambda: _tags_by_resource(ec2, ids),
                  lambda m: all(m[i] == want for i in ids),
                  "CreateTags did not leave both key pairs with both empty-valued tags")
    for key_id in ids:
        assert read[key_id] == want, f"one key pair read back tags {read[key_id]!r}, want {want!r}"

    for key in (_EXPLICIT, _CLEARED):
        hits = _until(lambda k=key: _key_ids_matching(ec2, ids, k, ""),
                      lambda s: s == set(ids), f"tag:{key} with an empty value did not match both")
        assert hits == set(ids), f"tag:{key}='' matched {len(hits)} of the 2 key pairs"

    stale = _until(lambda: _key_ids_matching(ec2, ids, _CLEARED, "filled"),
                   lambda s: s == set(), "the overwritten value still matched a filter")
    assert stale == set(), f"tag:{_CLEARED}=filled still matched {len(stale)} key pair(s)"

    on_pairs = _until(lambda: _embedded_tags(ec2, ids), lambda m: m == {i: want for i in ids},
                      "DescribeKeyPairs did not embed the empty-valued tags")
    assert on_pairs == {i: want for i in ids}, (
        f"DescribeKeyPairs embedded tags {on_pairs!r}, want {want!r} on each")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
