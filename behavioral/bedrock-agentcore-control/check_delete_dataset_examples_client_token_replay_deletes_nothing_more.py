"""delete-dataset-examples-client-token-replay-deletes-nothing-more."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-dataset-examples-client-token-replay-deletes-nothing-more"
GROUP = "idempotency"
SERVICES = ["bedrock-agentcore-control"]


def _client_token(ctx, hint: str) -> str:
    """An idempotency token of 33 to 256 letters and digits."""
    raw = ctx.unique_name(f"tok{hint}") + ctx.unique_name("x")
    return "".join(c for c in raw if c.isalnum()).ljust(40, "0")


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


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A DeleteDatasetExamples clientToken binds its id list: replayed with the same ids it succeeds
    again, and reused for a live id it is refused and spares that example, which a fresh token deletes.
    """
    bac = ctx.client("bedrock-agentcore-control")
    created = bac.create_dataset(
        datasetName="".join(c for c in ctx.unique_name("sim2realdstok") if c.isalnum()),
        source={"inlineExamples": {"examples": [
            {"scenario_id": f"case-{n}", "turns": [{"input": f"question {n}"}]} for n in range(4)
        ]}},
        schemaType="AGENTCORE_EVALUATION_PREDEFINED_V1",
        tags={"sim2real": CHECK},
    )
    dataset_id = created["datasetId"]
    ctx.on_cleanup(lambda did=dataset_id: _drop_dataset(bac, did))
    ready = _active(ctx, bac, dataset_id)
    assert ready["status"] == "ACTIVE", f"the dataset settled in {ready['status']!r}, expected 'ACTIVE'"

    seeded = _example_ids(bac, dataset_id)
    assert len(seeded) == 4, f"the dataset lists {len(seeded)} examples, expected the 4 it was created with"
    doomed = sorted(seeded)[:2]
    spared = seeded - set(doomed)
    token = _client_token(ctx, "d")

    first = bac.delete_dataset_examples(datasetId=dataset_id, exampleIds=doomed, clientToken=token)
    assert first["deletedCount"] == 2, f"the delete reported deletedCount {first['deletedCount']!r}, expected 2"
    after_first = _active(ctx, bac, dataset_id)
    assert after_first["exampleCount"] == 2, (
        f"after deleting 2 of 4 examples the count is {after_first['exampleCount']!r}, expected 2"
    )

    replay = bac.delete_dataset_examples(datasetId=dataset_id, exampleIds=doomed, clientToken=token)
    assert replay["datasetId"] == dataset_id, "the replay answered another dataset"
    assert replay["deletedCount"] == first["deletedCount"], (
        f"the replay reported deletedCount {replay['deletedCount']!r}, not the first call's "
        f"{first['deletedCount']!r}"
    )
    after_replay = _active(ctx, bac, dataset_id)
    assert after_replay["exampleCount"] == 2, (
        f"after the replay the count is {after_replay['exampleCount']!r}, expected it to stay 2"
    )
    remaining = _example_ids(bac, dataset_id)
    assert remaining == spared, (
        f"after the replay {len(remaining)} example(s) are listed; expected exactly the "
        f"{len(spared)} the delete spared"
    )

    live = sorted(spared)[0]
    try:
        reused = bac.delete_dataset_examples(datasetId=dataset_id, exampleIds=[live], clientToken=token)
    except ClientError as exc:
        err = exc.response["Error"]
        assert (err["Code"], err.get("Message")) == (
            "ValidationException", "Idempotency parameter mismatch exception"
        ), f"reusing the token for another id list failed with {err['Code']!r}: {err.get('Message')!r}"
        assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == 400, (
            f"the mismatch answered HTTP {exc.response['ResponseMetadata']['HTTPStatusCode']}, expected 400"
        )
    else:
        raise AssertionError(
            f"reusing the token for a live id was accepted with deletedCount {reused['deletedCount']!r}; "
            "expected ValidationException"
        )
    after_mismatch = _active(ctx, bac, dataset_id)
    assert after_mismatch["exampleCount"] == 2, (
        f"after the refused reuse the count is {after_mismatch['exampleCount']!r}, expected it to stay 2"
    )
    assert _example_ids(bac, dataset_id) == spared, "the refused token reuse removed a live example"

    control = bac.delete_dataset_examples(
        datasetId=dataset_id, exampleIds=[live], clientToken=_client_token(ctx, "c")
    )
    assert control["deletedCount"] == 1, (
        f"a fresh token on the live id reported deletedCount {control['deletedCount']!r}, expected 1"
    )
    after_control = _active(ctx, bac, dataset_id)
    assert after_control["exampleCount"] == 1, (
        f"after the fresh-token delete the count is {after_control['exampleCount']!r}, expected 1"
    )
    assert _example_ids(bac, dataset_id) == spared - {live}, (
        "the fresh-token delete did not leave exactly the other spared example listed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
