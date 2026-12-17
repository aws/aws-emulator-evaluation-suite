"""delete-dataset-examples-over-a-thousand-ids-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-dataset-examples-over-a-thousand-ids-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore-control"]


def _drop_dataset(bac, dataset_id: str, budget_s: float = 180.0) -> None:
    """Delete the dataset once it is not mid-update; only a missing dataset counts as gone."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        try:
            bac.delete_dataset(datasetId=dataset_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _active(ctx, bac, dataset_id: str) -> dict:
    """GetDataset once the dataset leaves CREATING/UPDATING."""
    left = ctx.time_left()
    budget_s = 150.0 if left is None else max(20.0, min(150.0, left - 60.0))
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        got = bac.get_dataset(datasetId=dataset_id)
        if got["status"] not in ("CREATING", "UPDATING"):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"dataset still {got['status']!r} after {budget_s:.0f}s")
        time.sleep(delay)
        delay = min(delay * 1.5, 6.0)


def _example_ids(bac, dataset_id: str) -> set:
    found = set()
    for page in bac.get_paginator("list_dataset_examples").paginate(datasetId=dataset_id):
        found.update(e["exampleId"] for e in page["examples"])
    return found


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError fn raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """DeleteDatasetExamples refuses a batch of 1001 example ids and deletes nothing, while the
    same batch at the 1000-id limit is accepted and removes the example it names.
    """
    bac = ctx.client("bedrock-agentcore-control")
    created = bac.create_dataset(
        datasetName="".join(c for c in ctx.unique_name("sim2realdsmax") if c.isalnum()),
        source={"inlineExamples": {"examples": [
            {"scenario_id": f"case-{n}", "turns": [{"input": f"question {n}"}]} for n in range(2)
        ]}},
        schemaType="AGENTCORE_EVALUATION_PREDEFINED_V1",
        tags={"sim2real": CHECK},
    )
    dataset_id = created["datasetId"]
    ctx.on_cleanup(lambda did=dataset_id: _drop_dataset(bac, did))
    ready = _active(ctx, bac, dataset_id)
    assert ready["status"] == "ACTIVE", f"the dataset settled in {ready['status']!r}, expected 'ACTIVE'"
    target, kept = sorted(_example_ids(bac, dataset_id))

    got = _refusal(lambda: bac.delete_dataset_examples(datasetId=dataset_id, exampleIds=[target] * 1001))
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'exampleIds' failed to satisfy constraint: "
        "Member must have length less than or equal to 1000",
    )
    assert got == expected, f"a 1001-id batch was answered {got!r}, expected {expected!r}"
    after = _active(ctx, bac, dataset_id)
    assert after["exampleCount"] == 2, f"after the refused batch the count is {after['exampleCount']!r}, expected 2"
    assert _example_ids(bac, dataset_id) == {target, kept}, "the refused batch still removed an example"

    bac.delete_dataset_examples(datasetId=dataset_id, exampleIds=[target] * 1000)
    _active(ctx, bac, dataset_id)
    assert _example_ids(bac, dataset_id) == {kept}, "the 1000-id batch did not leave just the other example"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
