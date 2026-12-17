"""list-inference-profiles-single-item-pages-match-unpaged-listing."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-inference-profiles-single-item-pages-match-unpaged-listing"
GROUP = "pagination"
SERVICES = ["bedrock"]

# A public cross-Region profile id; copying a model that needs a per-account access grant would be
# refused before the listing is reached.
_SOURCE = "us.amazon.nova-micro-v1:0"


def _drop(br, arn: str):
    """Delete one application profile; its own not-found code means it is already gone."""

    def _run() -> None:
        try:
            br.delete_inference_profile(inferenceProfileIdentifier=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return _run


def _walk(br, page_size: int) -> tuple[list[str], list[int]]:
    """All APPLICATION profile ARNs in listing order, and each page's item count."""
    arns, sizes, token = [], [], None
    for _ in range(60):
        kwargs = {"typeEquals": "APPLICATION", "maxResults": page_size}
        if token:
            kwargs["nextToken"] = token
        page = br.list_inference_profiles(**kwargs)
        batch = [p["inferenceProfileArn"] for p in page.get("inferenceProfileSummaries", [])]
        arns += batch
        sizes.append(len(batch))
        token = page.get("nextToken")
        if not token:
            return arns, sizes
    raise AssertionError(f"ListInferenceProfiles(maxResults={page_size}) did not end in 60 pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Paging APPLICATION inference profiles one per page yields every profile the check made
    exactly once and the same set an unpaged listing returns, with no page over its size.
    """
    br = ctx.client("bedrock")
    source = br.get_inference_profile(inferenceProfileIdentifier=_SOURCE)
    assert source["type"] == "SYSTEM_DEFINED", f"{_SOURCE} has type {source['type']!r}"

    mine = []
    for i in range(3):
        made = br.create_inference_profile(
            inferenceProfileName=ctx.unique_name(f"sim2real-ipage{i}-"),
            modelSource={"copyFrom": source["inferenceProfileArn"]},
            tags=[{"key": "sim2real", "value": CHECK}],
        )
        ctx.on_cleanup(_drop(br, made["inferenceProfileArn"]))
        mine.append(made["inferenceProfileArn"])

    deadline = time.monotonic() + max(30.0, min(120.0, ctx.time_left() - 60))
    while True:
        whole, _ = _walk(br, 1000)
        if set(mine) <= set(whole) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert set(mine) <= set(whole), (
        f"the unpaged listing holds {len(set(mine) & set(whole))} of the 3 created profiles"
    )

    paged, sizes = _walk(br, 1)
    assert max(sizes) == 1, f"a maxResults=1 page carried {max(sizes)} items; sizes {sizes!r}"
    assert len(sizes) >= 3, f"three own profiles came back in {len(sizes)} page(s) of one"
    counts = [paged.count(a) for a in mine]
    assert counts == [1, 1, 1], f"each created profile appears in the paged walk {counts!r} times"
    assert len(paged) == len(set(paged)), (
        f"the paged walk repeats {len(paged) - len(set(paged))} profile(s)"
    )
    own_paged = [a for a in paged if a in mine]
    own_whole = [a for a in whole if a in mine]
    assert sorted(own_paged) == sorted(own_whole), (
        f"paged and unpaged listings disagree on the created profiles: "
        f"{len(own_paged)} vs {len(own_whole)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
