"""add-dataset-examples-replayed-client-token-leaves-dataset-untouched."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-dataset-examples-replayed-client-token-leaves-dataset-untouched"
GROUP = "idempotency"
SERVICES = ["bedrock-agentcore-control"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A replayed AddDatasetExamples clientToken is answered from the first request (its updatedAt
    and addedCount, no example ids) and leaves the dataset unmodified; a new token is applied again.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_AddDatasetExamples.html
    """
    bac = ctx.client("bedrock-agentcore-control")
    created = bac.create_dataset(
        datasetName=re.sub(r"[^A-Za-z0-9]", "", ctx.unique_name("sim2realdsreplay"))[:90],
        schemaType="AGENTCORE_EVALUATION_PREDEFINED_V1",
        tags={"sim2real": CHECK},
    )
    dataset_id = created["datasetId"]
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,110}", dataset_id), (
        f"create returned a datasetId of {len(dataset_id)} chars off its pattern"
    )
    ctx.on_cleanup(lambda: _delete_dataset(bac, dataset_id))
    _settled(ctx, bac, dataset_id)

    batch = [
        {"scenario_id": "lost-luggage", "turns": [{"input": "My suitcase never arrived."}]},
        {"scenario_id": "seat-upgrade", "turns": [{"input": "Can I move to an aisle seat?"}]},
    ]
    scenario_ids = sorted(e["scenario_id"] for e in batch)
    token = str(uuid.uuid4())

    def _add(client_token):
        return bac.add_dataset_examples(
            datasetId=dataset_id,
            clientToken=client_token,
            source={"inlineExamples": {"examples": batch}},
        )

    first = _add(token)
    assert sorted(first["exampleIds"]) == scenario_ids, f"the first add returned ids {first['exampleIds']!r}"
    assert first["addedCount"] == 2, f"the first add reported addedCount {first['addedCount']!r}"
    after_first = _settled(ctx, bac, dataset_id)
    assert after_first["exampleCount"] == 2, f"the dataset counts {after_first['exampleCount']!r} examples"

    try:
        replay = _add(token)
    except ClientError as exc:
        raise AssertionError(f"the replayed add was refused: {exc.response['Error']!r}") from exc
    assert replay["updatedAt"] == first["updatedAt"], (
        f"the replay answered updatedAt {replay['updatedAt']!r}, the first request {first['updatedAt']!r}"
    )
    assert replay["addedCount"] == first["addedCount"], (
        f"the replay answered addedCount {replay['addedCount']!r}, the first {first['addedCount']!r}"
    )
    assert replay["exampleIds"] == [], f"the replay answered example ids {replay['exampleIds']!r}"

    after_replay = _settled(ctx, bac, dataset_id)
    assert after_replay["updatedAt"] == after_first["updatedAt"], (
        f"the replay modified the dataset: updatedAt {after_first['updatedAt']!r} -> "
        f"{after_replay['updatedAt']!r}"
    )
    stored = _draft_examples(bac, dataset_id)
    assert sorted(e["exampleId"] for e in stored) == scenario_ids, (
        f"after the replay the draft holds example ids {sorted(e['exampleId'] for e in stored)!r}"
    )

    # A new token is a new request: the same batch is applied again and the dataset is modified.
    fresh = _add(str(uuid.uuid4()))
    assert sorted(fresh["exampleIds"]) == scenario_ids, f"a fresh-token add returned {fresh['exampleIds']!r}"
    assert fresh["updatedAt"] > first["updatedAt"], (
        f"a fresh-token add answered updatedAt {fresh['updatedAt']!r}, not after {first['updatedAt']!r}"
    )
    after_fresh = _settled(ctx, bac, dataset_id)
    assert after_fresh["updatedAt"] > after_replay["updatedAt"], (
        f"a fresh-token add left the dataset's updatedAt at {after_fresh['updatedAt']!r}"
    )
    redrafted = _draft_examples(bac, dataset_id)
    redrafted_ids = sorted(e["exampleId"] for e in redrafted)
    assert set(fresh["exampleIds"]) <= set(redrafted_ids), (
        f"after the fresh-token add the draft holds example ids {redrafted_ids!r}, not the fresh batch "
        f"{sorted(fresh['exampleIds'])!r}"
    )


def _settled(ctx, bac, dataset_id):
    """GetDataset once the dataset leaves its transitional states; it must be ACTIVE."""
    left = ctx.time_left()
    deadline = time.monotonic() + (180.0 if left is None else max(5.0, min(180.0, left - 30.0)))
    while True:
        got = bac.get_dataset(datasetId=dataset_id)
        if got["status"] not in ("CREATING", "UPDATING"):
            assert got["status"] == "ACTIVE", f"dataset settled in status {got['status']!r}"
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"dataset still {got['status']!r} at the deadline")
        time.sleep(2.0)


def _draft_examples(bac, dataset_id):
    """Every example in the dataset's draft, following nextToken."""
    examples, kwargs = [], {"datasetId": dataset_id, "datasetVersion": "DRAFT"}
    while True:
        page = bac.list_dataset_examples(**kwargs)
        examples.extend(page["examples"])
        if not page.get("nextToken"):
            return examples
        kwargs["nextToken"] = page["nextToken"]


def _delete_dataset(bac, dataset_id):
    """Delete the dataset, waiting out a transitional state (ConflictException) a bounded time."""
    for attempt in range(8):
        try:
            bac.delete_dataset(datasetId=dataset_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 7:
                raise
        time.sleep(min(2.0 * 2**attempt, 20.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
