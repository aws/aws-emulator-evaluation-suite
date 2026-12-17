"""list-datasets-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-datasets-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore-control"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _all_ids(bac) -> set[str]:
    """Every dataset id ListDatasets returns, following nextToken for at most 20 pages."""
    ids: set[str] = set()
    args: dict = {"maxResults": 100}
    for _ in range(20):
        resp = bac.list_datasets(**args)
        ids.update(d["datasetId"] for d in resp["datasets"])
        if not resp.get("nextToken"):
            return ids
        args["nextToken"] = resp["nextToken"]
    raise AssertionError("ListDatasets still returned a nextToken after 20 pages")


def _remove_dataset(ctx, bac, dataset_id: str) -> None:
    """Delete the dataset and wait until reads refuse it."""
    deadline = time.monotonic() + min(180.0, max(20.0, (ctx.time_left() or 180.0) - 10.0))
    while True:
        try:
            status = bac.get_dataset(datasetId=dataset_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status not in ("CREATING", "UPDATING", "DELETING"):
            try:
                bac.delete_dataset(datasetId=dataset_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        if time.monotonic() > deadline:
            raise AssertionError(f"dataset still present in status {status!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListDatasets follows a nextToken it issued to the next page, and refuses a well-formed token
    it never issued with ValidationException rather than answering a page.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_ListDatasets.html
    """
    bac = ctx.client("bedrock-agentcore-control")
    own: set[str] = set()
    for i in range(2):
        resp = bac.create_dataset(
            datasetName=ctx.unique_name("sim2real_tok_").replace("-", "_")[:48],
            schemaType="AGENTCORE_EVALUATION_PREDEFINED_V1",
            source={"inlineExamples": {"examples": [{"scenario_id": f"tok-{i}", "turns": [{"input": f"ask {i}"}]}]}},
        )
        dataset_id = resp["datasetId"]
        ctx.on_cleanup(lambda d=dataset_id: _remove_dataset(ctx, bac, d))
        own.add(dataset_id)

    deadline = time.monotonic() + 120
    while True:
        listed = _all_ids(bac)
        if own <= listed or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert own <= listed, f"an unpaged read lists {len(own & listed)} of the 2 created datasets"

    first = bac.list_datasets(maxResults=1)
    issued = first.get("nextToken")
    assert len(first["datasets"]) == 1 and issued, (
        f"with 2 datasets, maxResults=1 returned {len(first['datasets'])} item(s) and nextToken present={bool(issued)}"
    )
    following = bac.list_datasets(maxResults=1, nextToken=issued)
    assert len(following["datasets"]) == 1, f"the issued token led to {len(following['datasets'])} item(s)"
    assert following["datasets"][0]["datasetId"] != first["datasets"][0]["datasetId"], (
        "the issued token answered the first page again"
    )

    forged = base64.b64encode(b"sim2real-never-issued-page-cursor").decode()
    got = _refusal(lambda: bac.list_datasets(maxResults=1, nextToken=forged))
    assert got == ("ValidationException", "Invalid nextToken"), f"an unissued nextToken answered {got!r}"

    again = bac.list_datasets(maxResults=1, nextToken=issued)
    assert [d["datasetId"] for d in again["datasets"]] == [d["datasetId"] for d in following["datasets"]], (
        "after the refusal the issued token no longer led to the same page"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
