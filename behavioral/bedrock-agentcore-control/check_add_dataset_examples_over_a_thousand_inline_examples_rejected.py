"""add-dataset-examples-over-a-thousand-inline-examples-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-dataset-examples-over-a-thousand-inline-examples-rejected"
GROUP = "limits"
SERVICES = ["bedrock-agentcore-control"]

_LIMIT = 1000
_TOO_MANY = (
    "1 validation error detected: Value at 'source.inlineExamples.examples' failed to satisfy "
    "constraint: Member must have length less than or equal to 1000"
)


def _batch(count, tag):
    return [
        {"scenario_id": f"{tag}-{n:04d}", "turns": [{"input": f"Question number {n} for {tag}."}]}
        for n in range(count)
    ]


def _rejection(fn):
    """The (code, message) a refused call raised; success is reported as a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    out.pop("ResponseMetadata", None)
    raise AssertionError(f"the request was accepted, expected a refusal: added {out.get('addedCount')!r}")


def _steady(bac, dataset_id, budget_s=180.0):
    """GetDataset after the dataset leaves CREATING or UPDATING."""
    deadline = time.monotonic() + budget_s
    while True:
        got = bac.get_dataset(datasetId=dataset_id)
        if got["status"] not in ("CREATING", "UPDATING"):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"dataset still {got['status']!r} after {budget_s}s")
        time.sleep(2.0)


def _example_ids(bac, dataset_id):
    ids, token = [], None
    while True:
        kwargs = {"datasetId": dataset_id, "maxResults": 1000}
        if token:
            kwargs["nextToken"] = token
        page = bac.list_dataset_examples(**kwargs)
        ids.extend(e["exampleId"] for e in page["examples"])
        token = page.get("nextToken")
        if not token:
            return ids


def _listing_until(bac, dataset_id, wanted, budget_s=60.0):
    """Sorted example ids, re-read until they equal ``wanted`` or the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        listed = sorted(_example_ids(bac, dataset_id))
        if listed == wanted or time.monotonic() > deadline:
            return listed
        time.sleep(2.0)


def _discard(bac, dataset_id, attempts=8):
    """Delete the dataset; ConflictException means it is still busy and is retried with backoff."""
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


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """AddDatasetExamples refuses 1001 inline examples in one request and adds none of them, while the
    same request with exactly 1000 examples is accepted and stores all 1000.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_AddDatasetExamples.html
    """
    bac = ctx.client("bedrock-agentcore-control")
    name = "".join(ch for ch in ctx.unique_name("sim2realexcap") if ch.isalnum())[:48]
    made = bac.create_dataset(
        datasetName=name,
        schemaType="AGENTCORE_EVALUATION_PREDEFINED_V1",
        tags={"sim2real": CHECK},
    )
    dataset_id = made["datasetId"]
    ctx.on_cleanup(lambda did=dataset_id: _discard(bac, did))
    empty = _steady(bac, dataset_id)
    assert empty["status"] == "ACTIVE", f"new dataset settled as {empty['status']!r}, expected 'ACTIVE'"
    assert empty["exampleCount"] == 0, f"new dataset holds {empty['exampleCount']!r} examples, expected 0"

    over = _batch(_LIMIT + 1, "over")
    got = _rejection(
        lambda: bac.add_dataset_examples(datasetId=dataset_id, source={"inlineExamples": {"examples": over}})
    )
    assert got == ("ValidationException", _TOO_MANY), (
        f"AddDatasetExamples with {_LIMIT + 1} examples returned {got!r}, "
        f"expected {('ValidationException', _TOO_MANY)!r}"
    )
    after_refusal = _steady(bac, dataset_id)
    assert after_refusal["exampleCount"] == 0, (
        f"the refused request left {after_refusal['exampleCount']!r} examples, expected 0"
    )

    at_limit = _batch(_LIMIT, "fit")
    added = bac.add_dataset_examples(datasetId=dataset_id, source={"inlineExamples": {"examples": at_limit}})
    assert added["addedCount"] == _LIMIT, f"AddDatasetExamples at the limit added {added['addedCount']!r}, expected {_LIMIT}"

    final = _steady(bac, dataset_id)
    assert final["status"] == "ACTIVE", f"dataset settled as {final['status']!r} after the add, expected 'ACTIVE'"
    assert final["exampleCount"] == _LIMIT, f"GetDataset reports {final['exampleCount']!r} examples, expected {_LIMIT}"
    wanted = sorted(e["scenario_id"] for e in at_limit)
    listed = _listing_until(bac, dataset_id, wanted)
    assert listed == wanted, (
        f"ListDatasetExamples returned {len(listed)} ids ({listed[:3]!r}...), expected the {_LIMIT} 'fit-' ids"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
