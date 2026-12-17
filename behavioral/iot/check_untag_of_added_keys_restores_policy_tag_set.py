"""untag-of-added-keys-restores-policy-tag-set."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-of-added-keys-restores-policy-tag-set"
GROUP = "tagging"
SERVICES = ["iot"]

_DOCUMENT = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "iot:Connect", "Resource": "*"}],
})


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tag_map(iot, arn: str) -> dict[str, str]:
    """Every tag on ``arn``, across all pages, as a key-to-value map."""
    found: dict[str, str] = {}
    token = None
    while True:
        kwargs = {"resourceArn": arn}
        if token:
            kwargs["nextToken"] = token
        page = iot.list_tags_for_resource(**kwargs)
        for t in page["tags"]:
            assert t["Key"] not in found, f"tag key {t['Key']!r} listed twice"
            found[t["Key"]] = t["Value"]
        token = page.get("nextToken")
        if not token:
            return found


def _converge(iot, arn: str, want: dict[str, str], stage: str) -> None:
    """Re-read the tag set until it equals ``want``; tags may land after the write returns."""
    deadline = time.monotonic() + 30
    while True:
        got = _tag_map(iot, arn)
        if got == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{stage}: tags read {got!r}, expected {want!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Untagging exactly the keys a TagResource added restores the policy's earlier tag set,
    while untagging a key whose value TagResource overwrote removes it outright: the earlier
    value is not brought back.
    """
    iot = ctx.client("iot")
    name = ctx.unique_name("sim2real-tagset-")

    created = iot.create_policy(
        policyName=name,
        policyDocument=_DOCUMENT,
        tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "tier", "Value": "base"}],
    )
    ctx.on_cleanup(_teardown(lambda n=name: iot.delete_policy(policyName=n), "ResourceNotFoundException"))
    arn = created["policyArn"]

    before = {"sim2real": CHECK, "tier": "base"}
    _converge(iot, arn, before, "tags given at create")

    iot.tag_resource(
        resourceArn=arn,
        tags=[{"Key": "owner", "Value": "fleet-ops"}, {"Key": "blank", "Value": ""}],
    )
    _converge(iot, arn, {**before, "owner": "fleet-ops", "blank": ""}, "after adding two keys")

    iot.untag_resource(resourceArn=arn, tagKeys=["owner", "blank"])
    _converge(iot, arn, before, "after untagging the added keys")

    iot.tag_resource(resourceArn=arn, tags=[{"Key": "tier", "Value": "edge"}])
    _converge(iot, arn, {"sim2real": CHECK, "tier": "edge"}, "after overwriting tier")

    iot.untag_resource(resourceArn=arn, tagKeys=["tier"])
    _converge(iot, arn, {"sim2real": CHECK}, "after untagging the overwritten key")

    policy = iot.get_policy(policyName=name)
    assert policy["policyArn"] == arn, "the policy changed identity across tag edits"
    assert json.loads(policy["policyDocument"]) == json.loads(_DOCUMENT), (
        f"tag edits altered the policy document: {policy['policyDocument']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
