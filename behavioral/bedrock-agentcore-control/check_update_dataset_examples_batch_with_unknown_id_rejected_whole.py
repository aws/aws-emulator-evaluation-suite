"""update-dataset-examples-batch-with-unknown-id-rejected-whole."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-dataset-examples-batch-with-unknown-id-rejected-whole"
GROUP = "validation"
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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _settled(client, dataset_id: str, budget_s: float) -> dict:
    """Poll GetDataset until the dataset reads ACTIVE; raise with the last answer otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        got = client.get_dataset(datasetId=dataset_id)
        if got["status"] == "ACTIVE":
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"dataset not ACTIVE within {budget_s:.0f}s; status {got['status']!r}")
        time.sleep(2)


def _turn_inputs(client, dataset_id: str) -> dict:
    """The working copy's examples as {exampleId: [turn inputs]}, across every page."""
    out = {}
    pages = client.get_paginator("list_dataset_examples").paginate(datasetId=dataset_id, datasetVersion="DRAFT")
    for page in pages:
        for example in page["examples"]:
            out[example["exampleId"]] = [t["input"] for t in example["turns"]]
    return out


def _delete_dataset(client, dataset_id: str, budget_s: float) -> None:
    client.delete_dataset(datasetId=dataset_id)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            client.get_dataset(datasetId=dataset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"dataset still readable {budget_s:.0f}s after DeleteDataset")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An UpdateDatasetExamples batch naming one example id the dataset never held is refused whole:
    its valid neighbour is left unwritten, and the same batch without the unknown id then applies.
    """
    client = ctx.client("bedrock-agentcore-control")
    budget_s = max(60.0, min(240.0, ctx.time_left() / 6))

    name = "".join(ch if ch.isalnum() else "_" for ch in ctx.unique_name("sim2real_dsbatch_"))[:48]
    dataset_id = client.create_dataset(
        datasetName=name,
        schemaType="AGENTCORE_EVALUATION_PREDEFINED_V1",
        tags={"sim2real": CHECK},
    )["datasetId"]
    ctx.on_cleanup(
        _teardown(lambda: _delete_dataset(client, dataset_id, budget_s), "ResourceNotFoundException")
    )
    _settled(client, dataset_id, budget_s)

    added = client.add_dataset_examples(
        datasetId=dataset_id,
        source={
            "inlineExamples": {
                "examples": [
                    {"scenario_id": "billing-question", "turns": [{"input": "Why was I charged twice?"}]},
                    {"scenario_id": "shipping-delay", "turns": [{"input": "My parcel is three days late."}]},
                ]
            }
        },
    )
    assert sorted(added["exampleIds"]) == ["billing-question", "shipping-delay"], (
        f"AddDatasetExamples returned ids {added['exampleIds']!r}"
    )
    _settled(client, dataset_id, budget_s)

    control = client.update_dataset_examples(
        datasetId=dataset_id,
        examples=[{"exampleId": "billing-question", "scenario_id": "billing-question",
                   "turns": [{"input": "Please explain the duplicate charge."}]}],
    )
    assert control["updatedCount"] == 1, f"control update reported {control['updatedCount']!r} examples"
    _settled(client, dataset_id, budget_s)
    before = _turn_inputs(client, dataset_id)
    assert before == {
        "billing-question": ["Please explain the duplicate charge."],
        "shipping-delay": ["My parcel is three days late."],
    }, f"working copy after the control update was {before!r}"

    missing = ctx.unique_name("sim2real-absent-")
    revised_shipping = {"exampleId": "shipping-delay", "scenario_id": "shipping-delay",
                        "turns": [{"input": "Where is my parcel now?"}]}
    code, message = _refusal(
        lambda: client.update_dataset_examples(
            datasetId=dataset_id,
            examples=[
                revised_shipping,
                {"exampleId": missing, "scenario_id": missing, "turns": [{"input": "Never stored."}]},
            ],
        )
    )
    assert missing in message, f"the refusal message does not name the unknown example id: {message!r}"
    assert (code, message.replace(missing, "<id>")) == (
        "ResourceNotFoundException",
        "The following example IDs were not found: <id>",
    ), f"a batch naming an unknown example id was refused with {(code, message)!r}"

    after_refusal = _settled(client, dataset_id, budget_s)
    assert after_refusal["exampleCount"] == 2, (
        f"exampleCount after the refused batch is {after_refusal['exampleCount']!r}, expected 2"
    )
    assert _turn_inputs(client, dataset_id) == before, (
        f"the refused batch changed the working copy: {_turn_inputs(client, dataset_id)!r}"
    )

    applied = client.update_dataset_examples(datasetId=dataset_id, examples=[revised_shipping])
    assert applied["updatedCount"] == 1, f"the batch without the unknown id updated {applied['updatedCount']!r}"
    _settled(client, dataset_id, budget_s)
    final = _turn_inputs(client, dataset_id)
    assert final == {
        "billing-question": ["Please explain the duplicate charge."],
        "shipping-delay": ["Where is my parcel now?"],
    }, f"working copy after the corrected batch was {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
