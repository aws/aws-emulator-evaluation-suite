"""tag-resource-past-fifty-user-tags-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-past-fifty-user-tags-rejected"
GROUP = "limits"
SERVICES = ["bedrock-agentcore-control"]

_CAP = 50
_OVER_CAP = "The resultant tag set must not have more than 50 user tags."


def _refusal(fn):
    """(code, message) of the refused call; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted but should have been refused: {answer!r}")


def _dataset_name(ctx):
    return "".join(ch for ch in ctx.unique_name("sim2realtagcap") if ch.isalnum())[:48]


def _settle(bac, dataset_id, budget_s=120.0):
    """GetDataset once the dataset has left CREATING and UPDATING."""
    deadline = time.monotonic() + budget_s
    while True:
        got = bac.get_dataset(datasetId=dataset_id)
        if got["status"] not in ("CREATING", "UPDATING"):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"dataset still {got['status']!r} after {budget_s}s")
        time.sleep(2.0)


def _drop_dataset(bac, dataset_id, attempts=8):
    """Delete the dataset, waiting out a ConflictException while it is busy."""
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


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """On a resource holding 50 tags, TagResource adding a new key is refused for the resultant set,
    while rewriting an existing key's value is accepted; the stored set stays at 50 keys.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/tagging.html
    """
    bac = ctx.client("bedrock-agentcore-control")
    initial = {f"slot-{n:02d}": f"value-{n}" for n in range(_CAP - 1)}
    initial["sim2real"] = CHECK
    assert len(initial) == _CAP

    created = bac.create_dataset(
        datasetName=_dataset_name(ctx),
        schemaType="AGENTCORE_EVALUATION_PREDEFINED_V1",
        tags=initial,
    )
    dataset_id = created["datasetId"]
    ctx.on_cleanup(lambda did=dataset_id: _drop_dataset(bac, did))
    arn = created["datasetArn"]
    _settle(bac, dataset_id)

    stored = bac.list_tags_for_resource(resourceArn=arn)["tags"]
    assert stored == initial, f"creation tags read back as {len(stored)} keys, expected the {_CAP} sent: {stored!r}"

    # Legal neighbour: a request that keeps the set at 50 keys is accepted.
    bac.tag_resource(resourceArn=arn, tags={"slot-00": "rewritten"})

    got = _refusal(lambda: bac.tag_resource(resourceArn=arn, tags={"slot-extra": "one-too-many"}))
    assert got == ("BadRequestException", _OVER_CAP), (
        f"TagResource adding a 51st key returned {got!r}, expected {('BadRequestException', _OVER_CAP)!r}"
    )

    final = bac.list_tags_for_resource(resourceArn=arn)["tags"]
    expected = dict(initial, **{"slot-00": "rewritten"})
    assert "slot-extra" not in final, f"the refused key was stored anyway: {final.get('slot-extra')!r}"
    assert len(final) == _CAP, f"the tag set holds {len(final)} keys after the refusal, expected {_CAP}"
    assert final == expected, f"tag set after the rewrite and the refusal differs from expected: {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
