"""tag-keys-differing-only-in-case-are-distinct-tags."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-keys-differing-only-in-case-are-distinct-tags"
GROUP = "state"
SERVICES = ["bedrock-agentcore-control"]


def _quiet(bac, dataset_id, budget_s=120.0):
    """Status once the dataset has stopped CREATING or UPDATING."""
    deadline = time.monotonic() + budget_s
    while True:
        status = bac.get_dataset(datasetId=dataset_id)["status"]
        if status not in ("CREATING", "UPDATING"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"dataset still {status!r} after {budget_s}s")
        time.sleep(2.0)


def _tags_until(bac, arn, wanted, budget_s=60.0):
    """ListTagsForResource, re-read until it equals ``wanted`` or the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = bac.list_tags_for_resource(resourceArn=arn)["tags"]
        if seen == wanted or time.monotonic() > deadline:
            return seen
        time.sleep(2.0)


def _delete(bac, dataset_id, attempts=8):
    """Delete the dataset, backing off while it answers ConflictException."""
    for attempt in range(attempts):
        try:
            bac.delete_dataset(datasetId=dataset_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == attempts - 1:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Tag keys that differ only in letter case are stored as two tags with their own values, and
    UntagResource of one removes it and leaves the other.
    """
    bac = ctx.client("bedrock-agentcore-control")
    name = "".join(ch for ch in ctx.unique_name("sim2realtagcase") if ch.isalnum())[:48]
    made = bac.create_dataset(
        datasetName=name,
        schemaType="AGENTCORE_EVALUATION_PREDEFINED_V1",
        tags={"sim2real": CHECK, "stage": "lower"},
    )
    dataset_id = made["datasetId"]
    ctx.on_cleanup(lambda did=dataset_id: _delete(bac, did))
    arn = made["datasetArn"]
    status = _quiet(bac, dataset_id)
    assert status == "ACTIVE", f"dataset settled as {status!r}, expected 'ACTIVE'"

    bac.tag_resource(resourceArn=arn, tags={"Stage": "title", "STAGE": "upper"})
    both = {"sim2real": CHECK, "stage": "lower", "Stage": "title", "STAGE": "upper"}
    seen = _tags_until(bac, arn, both)
    assert seen == both, f"after tagging 'Stage' and 'STAGE' the resource lists {seen!r}, expected {both!r}"

    bac.untag_resource(resourceArn=arn, tagKeys=["Stage"])
    rest = {"sim2real": CHECK, "stage": "lower", "STAGE": "upper"}
    left = _tags_until(bac, arn, rest)
    assert left == rest, f"after UntagResource of 'Stage' the resource lists {left!r}, expected {rest!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
