"""list-datasets-small-pages-concatenate-to-full-listing."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-datasets-small-pages-concatenate-to-full-listing"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore-control"]

_PAGE = 2
_MAX_PAGES = 50


def _dataset_name(ctx) -> str:
    return ctx.unique_name("sim2real_pg_").replace("-", "_")[:48]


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


def _walk(bac, **page_args) -> list[list[str]]:
    """Every page of ListDatasets as a list of dataset ids, following nextToken to the end."""
    pages: list[list[str]] = []
    token = None
    while True:
        args = dict(page_args)
        if token:
            args["nextToken"] = token
        resp = bac.list_datasets(**args)
        pages.append([d["datasetId"] for d in resp["datasets"]])
        token = resp.get("nextToken")
        if not token:
            return pages
        if len(pages) >= _MAX_PAGES:
            raise AssertionError(f"ListDatasets still returned a nextToken after {_MAX_PAGES} pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListDatasets read two at a time returns pages of at most two whose concatenation holds each
    dataset the check created exactly once, the same set a single full-size read returns.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_ListDatasets.html
    """
    bac = ctx.client("bedrock-agentcore-control")
    own: set[str] = set()
    for i in range(3):
        resp = bac.create_dataset(
            datasetName=_dataset_name(ctx),
            schemaType="AGENTCORE_EVALUATION_PREDEFINED_V1",
            source={"inlineExamples": {"examples": [{"scenario_id": f"page-{i}", "turns": [{"input": f"question {i}"}]}]}},
        )
        dataset_id = resp["datasetId"]
        ctx.on_cleanup(lambda d=dataset_id: _remove_dataset(ctx, bac, d))
        own.add(dataset_id)

    deadline = time.monotonic() + 120
    while True:
        full = [i for page in _walk(bac, maxResults=100) for i in page]
        if own <= set(full) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert own <= set(full), f"a full read lists {len(own & set(full))} of the 3 created datasets"

    deadline = time.monotonic() + 120
    while True:
        pages = _walk(bac, maxResults=_PAGE)
        if own <= {i for page in pages for i in page} or time.monotonic() > deadline:
            break
        time.sleep(2)
    sizes = [len(p) for p in pages]
    assert max(sizes) <= _PAGE, f"maxResults={_PAGE} returned page sizes {sizes!r}"
    paged_own = [i for page in pages for i in page if i in own]
    assert sorted(paged_own) == sorted(own), (
        f"the small pages carried {len(paged_own)} entries for the 3 created datasets "
        f"({len(set(paged_own))} distinct), expected each once"
    )
    assert len(pages) >= 2, f"3 datasets read {_PAGE} at a time came back in {len(pages)} page(s)"

    full_own = [i for i in full if i in own]
    assert sorted(full_own) == sorted(paged_own), "the full read and the small pages disagree on the created datasets"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
