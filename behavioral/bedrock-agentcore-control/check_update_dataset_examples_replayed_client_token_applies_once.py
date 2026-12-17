"""update-dataset-examples-replayed-client-token-applies-once."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-dataset-examples-replayed-client-token-applies-once"
GROUP = "idempotency"
SERVICES = ["bedrock-agentcore-control"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless its code is not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _token() -> str:
    """A client token inside the 33-256 character bound the operation declares."""
    return uuid.uuid4().hex + uuid.uuid4().hex[:8]


def _dataset_name(ctx) -> str:
    raw = ctx.unique_name("sim2real_dsidem_")
    return "".join(c if c.isalnum() else "_" for c in raw)[:48]


def _wait_active(control, dataset_id: str, budget_s: float) -> dict:
    """Read GetDataset until it reports ACTIVE; raise naming the last status otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = control.get_dataset(datasetId=dataset_id)
        if seen["status"] == "ACTIVE":
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"dataset never reached ACTIVE in {budget_s:.0f}s: {seen['status']!r}")
        time.sleep(2)


def _working_copy(control, dataset_id: str) -> dict:
    """Map each DRAFT example id to the list of its turn inputs, over every page."""
    found = {}
    paginator = control.get_paginator("list_dataset_examples")
    for page in paginator.paginate(datasetId=dataset_id, datasetVersion="DRAFT"):
        for item in page["examples"]:
            found[item["exampleId"]] = [turn["input"] for turn in item["turns"]]
    return found


def _drop_dataset(control, dataset_id: str, budget_s: float) -> None:
    control.delete_dataset(datasetId=dataset_id)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            control.get_dataset(datasetId=dataset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"dataset still readable {budget_s:.0f}s after its delete")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateDatasetExamples resent with its client token and identical examples returns the first
    answer and writes nothing again: an edit made in between under another token survives the resend.
    """
    control = ctx.client("bedrock-agentcore-control")
    budget_s = max(60.0, min(240.0, ctx.time_left() / 6))

    dataset_id = control.create_dataset(
        datasetName=_dataset_name(ctx),
        schemaType="AGENTCORE_EVALUATION_PREDEFINED_V1",
        tags={"sim2real": CHECK},
    )["datasetId"]
    ctx.on_cleanup(
        _teardown(lambda: _drop_dataset(control, dataset_id, budget_s), "ResourceNotFoundException")
    )
    _wait_active(control, dataset_id, budget_s)

    control.add_dataset_examples(
        datasetId=dataset_id,
        source={"inlineExamples": {"examples": [
            {"scenario_id": "warranty-claim", "turns": [{"input": "My kettle stopped heating."}]},
        ]}},
    )
    _wait_active(control, dataset_id, budget_s)

    first_body = [{"exampleId": "warranty-claim", "scenario_id": "warranty-claim",
                   "turns": [{"input": "The kettle broke after two weeks."}]}]
    token = _token()
    first = control.update_dataset_examples(datasetId=dataset_id, clientToken=token, examples=first_body)
    assert first["updatedCount"] == 1, f"the first update reported updatedCount {first['updatedCount']!r}"
    _wait_active(control, dataset_id, budget_s)
    assert _working_copy(control, dataset_id) == {"warranty-claim": ["The kettle broke after two weeks."]}, (
        f"working copy after the first update: {_working_copy(control, dataset_id)!r}"
    )

    resent = control.update_dataset_examples(datasetId=dataset_id, clientToken=token, examples=first_body)
    assert (resent["datasetId"], resent["updatedCount"]) == (first["datasetId"], first["updatedCount"]), (
        f"the resend answered {(resent['datasetId'], resent['updatedCount'])!r}, "
        f"the first call {(first['datasetId'], first['updatedCount'])!r}"
    )

    other = control.update_dataset_examples(
        datasetId=dataset_id,
        clientToken=_token(),
        examples=[{"exampleId": "warranty-claim", "scenario_id": "warranty-claim",
                   "turns": [{"input": "Can I get a replacement kettle?"}]}],
    )
    assert other["updatedCount"] == 1, f"the update under a new token reported {other['updatedCount']!r}"
    _wait_active(control, dataset_id, budget_s)

    again = control.update_dataset_examples(datasetId=dataset_id, clientToken=token, examples=first_body)
    assert again["updatedCount"] == first["updatedCount"], (
        f"a late resend of the first token answered updatedCount {again['updatedCount']!r}"
    )
    settled = _wait_active(control, dataset_id, budget_s)
    assert settled["exampleCount"] == 1, f"exampleCount after the resends is {settled['exampleCount']!r}"
    final = _working_copy(control, dataset_id)
    assert final == {"warranty-claim": ["Can I get a replacement kettle?"]}, (
        f"the resent token rewrote the example; working copy is {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
