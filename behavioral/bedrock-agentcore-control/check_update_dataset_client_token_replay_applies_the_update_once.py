"""update-dataset-client-token-replay-applies-the-update-once."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-dataset-client-token-replay-applies-the-update-once"
GROUP = "idempotency"
SERVICES = ["bedrock-agentcore-control"]


def _dataset_name(ctx, stem: str) -> str:
    """Letters, digits and underscores only, so the name stays inside the dataset id grammar."""
    raw = ctx.unique_name(stem)
    return "".join(ch if ch.isalnum() else "_" for ch in raw)[:48]


def _settled(bac, dataset_id: str) -> dict:
    """GetDataset once the dataset has left CREATING and UPDATING."""
    deadline = time.monotonic() + 180
    while True:
        state = bac.get_dataset(datasetId=dataset_id)
        if state["status"] not in ("CREATING", "UPDATING"):
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"dataset still {state['status']!r} after three minutes")
        time.sleep(2)


def _discard(bac, dataset_id: str) -> None:
    try:
        bac.delete_dataset(datasetId=dataset_id)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            bac.get_dataset(datasetId=dataset_id)
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("dataset still readable two minutes after its delete")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateDataset repeated with its clientToken and the same description answers the first
    call's result and changes nothing more, while an update under a new token is applied anew.
    """
    bac = ctx.client("bedrock-agentcore-control")
    dataset_name = _dataset_name(ctx, "sim2real_dsupd_")
    made = bac.create_dataset(
        datasetName=dataset_name,
        description="description before any update",
        schemaType="AGENTCORE_EVALUATION_PREDEFINED_V1",
        source={"inlineExamples": {"examples": [
            {"scenario_id": "greeting", "turns": [{"input": "Say hello in one word."}]},
        ]}},
        tags={"sim2real": CHECK},
    )
    dataset_id = made["datasetId"]
    ctx.on_cleanup(lambda did=dataset_id: _discard(bac, did))
    assert re.fullmatch(re.escape(dataset_name) + r"-[a-zA-Z0-9]{10}", dataset_id), (
        f"the dataset id of length {len(dataset_id)} is not the name, a hyphen and a "
        "10-character suffix"
    )
    assert re.fullmatch(
        rf"arn:[^:]+:bedrock-agentcore:{re.escape(ctx.region)}:{ctx.account}:dataset/"
        + re.escape(dataset_id),
        made["datasetArn"],
    ), "the dataset ARN is not this account's and Region's dataset ARN for the id"
    created = _settled(bac, dataset_id)
    assert created["status"] == "ACTIVE", f"the new dataset settled as {created['status']!r}"

    token = ctx.unique_name("sim2real-update-dataset-replay-token-")
    wanted = "description set once under one token"
    first = bac.update_dataset(datasetId=dataset_id, description=wanted, clientToken=token)
    assert first["datasetId"] == dataset_id, "the update answered another dataset id"
    after_first = _settled(bac, dataset_id)
    assert after_first["description"] == wanted, (
        f"after the update the description reads {after_first['description']!r}"
    )

    second = bac.update_dataset(datasetId=dataset_id, description=wanted, clientToken=token)
    assert second["datasetArn"] == first["datasetArn"], "the replay answered another dataset ARN"
    assert second["updatedAt"] == first["updatedAt"], (
        f"the replay answered updatedAt {second['updatedAt']!r}, the first call "
        f"{first['updatedAt']!r}"
    )
    after_replay = _settled(bac, dataset_id)
    assert after_replay["updatedAt"] == after_first["updatedAt"], (
        f"the replay moved the dataset's updatedAt from {after_first['updatedAt']!r} to "
        f"{after_replay['updatedAt']!r}"
    )
    assert after_replay["description"] == wanted, (
        f"after the replay the description reads {after_replay['description']!r}"
    )

    third = bac.update_dataset(
        datasetId=dataset_id, description=wanted,
        clientToken=ctx.unique_name("sim2real-update-dataset-other-token-"),
    )
    assert third["updatedAt"] > first["updatedAt"], (
        f"an update under a new token answered updatedAt {third['updatedAt']!r}, not later than "
        f"the first update's {first['updatedAt']!r}"
    )
    after_third = _settled(bac, dataset_id)
    assert after_third["updatedAt"] > after_first["updatedAt"], (
        f"the new-token update left the dataset's updatedAt at {after_third['updatedAt']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
