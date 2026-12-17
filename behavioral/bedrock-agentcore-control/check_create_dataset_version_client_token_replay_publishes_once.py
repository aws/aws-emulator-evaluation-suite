"""create-dataset-version-client-token-replay-publishes-once."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-dataset-version-client-token-replay-publishes-once"
GROUP = "idempotency"
SERVICES = ["bedrock-agentcore-control"]

_SETTLED = ("ACTIVE", "CREATE_FAILED", "UPDATE_FAILED")


def _token() -> str:
    """A fresh idempotency token inside the 33-256 character bound."""
    return f"tok{uuid.uuid4().hex}{uuid.uuid4().hex}"


def _example(scenario: str, prompt: str) -> dict:
    """One single-turn evaluation example."""
    return {"scenario_id": scenario, "turns": [{"input": prompt}]}


def _budget(ctx, ceiling: float) -> float:
    left = ctx.time_left()
    if left is None:
        return ceiling
    return max(15.0, min(ceiling, left - 60.0))


def _settle(ctx, bac, dataset_id: str) -> dict:
    """Read the dataset until it leaves CREATING/UPDATING; raise when the wait runs out."""
    stop = time.monotonic() + _budget(ctx, 180.0)
    while True:
        ds = bac.get_dataset(datasetId=dataset_id)
        if ds["status"] in _SETTLED:
            return ds
        if time.monotonic() > stop:
            raise AssertionError(f"dataset still {ds['status']!r} when the wait ran out")
        time.sleep(2)


def _versions(bac, dataset_id: str) -> dict:
    """Published versions of the dataset, version label -> example count, every page read."""
    out: dict = {}
    kwargs = {"datasetId": dataset_id}
    while True:
        page = bac.list_dataset_versions(**kwargs)
        for v in page["versions"]:
            out[v["datasetVersion"]] = v["exampleCount"]
        if not page.get("nextToken"):
            return out
        kwargs["nextToken"] = page["nextToken"]


def _drop_dataset(bac, dataset_id: str) -> None:
    """Delete the dataset once it is settled and wait until a read reports it gone."""
    stop = time.monotonic() + 150.0
    sent = False
    pause = 2.0
    while True:
        try:
            status = bac.get_dataset(datasetId=dataset_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not sent and status in _SETTLED:
            try:
                bac.delete_dataset(datasetId=dataset_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            sent = True
        if time.monotonic() > stop:
            raise AssertionError(f"dataset still present ({status!r}) after the delete wait")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Replaying CreateDatasetVersion with its first client token returns the version it published and
    publishes nothing new, even after the draft gained an example; a fresh token publishes the next one.
    """
    bac = ctx.client("bedrock-agentcore-control")
    name = "".join(c for c in ctx.unique_name("sim2realdsv") if c.isalnum())[:48]

    created = bac.create_dataset(
        datasetName=name,
        source={"inlineExamples": {"examples": [_example("arith", "what is two plus two")]}},
        schemaType="AGENTCORE_EVALUATION_PREDEFINED_V1",
        tags={"sim2real": CHECK},
    )
    dataset_id = created["datasetId"]
    ctx.on_cleanup(lambda did=dataset_id: _drop_dataset(bac, did))
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,110}", dataset_id), (
        f"CreateDataset returned id {dataset_id!r}, outside the documented 1-110 character id form"
    )
    ds = _settle(ctx, bac, dataset_id)
    assert ds["status"] == "ACTIVE", f"new dataset settled in {ds['status']!r}, expected 'ACTIVE'"

    token = _token()
    first = bac.create_dataset_version(datasetId=dataset_id, clientToken=token)
    published = first["datasetVersion"]
    assert published.isdigit(), f"CreateDatasetVersion returned version {published!r}, expected a number"
    ds = _settle(ctx, bac, dataset_id)
    assert ds["status"] == "ACTIVE", f"dataset settled in {ds['status']!r} after publishing"

    replay = bac.create_dataset_version(datasetId=dataset_id, clientToken=token)
    assert replay["datasetVersion"] == published, (
        f"the replay returned version {replay['datasetVersion']!r}, the first call published {published!r}"
    )
    assert replay["datasetId"] == dataset_id, "the replay named a different dataset than the first call"
    _settle(ctx, bac, dataset_id)
    listed = _versions(bac, dataset_id)
    assert listed == {published: 1}, (
        f"after the replay the published versions are {listed!r}, expected only {published!r} with 1 example"
    )

    added = bac.add_dataset_examples(
        datasetId=dataset_id,
        source={"inlineExamples": {"examples": [_example("colour", "name a primary colour")]}},
    )
    assert added["addedCount"] == 1, f"AddDatasetExamples added {added['addedCount']!r}, expected 1"
    _settle(ctx, bac, dataset_id)

    late = bac.create_dataset_version(datasetId=dataset_id, clientToken=token)
    assert late["datasetVersion"] == published, (
        f"a replay after the draft changed returned {late['datasetVersion']!r}, expected {published!r}"
    )
    _settle(ctx, bac, dataset_id)
    listed = _versions(bac, dataset_id)
    assert listed == {published: 1}, (
        f"a replay after the draft changed left versions {listed!r}, expected only {published!r} with 1 example"
    )

    fresh = bac.create_dataset_version(datasetId=dataset_id, clientToken=_token())
    second = fresh["datasetVersion"]
    assert second.isdigit() and int(second) > int(published), (
        f"a fresh token published version {second!r}, expected a number above {published!r}"
    )
    _settle(ctx, bac, dataset_id)
    listed = _versions(bac, dataset_id)
    assert listed == {published: 1, second: 2}, (
        f"after a fresh token the versions are {listed!r}, expected {published!r}:1 and {second!r}:2"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
