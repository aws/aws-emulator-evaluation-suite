"""hub-model-reference-presigned-urls-page-through-artifacts."""
from __future__ import annotations

import time
from urllib.parse import urlsplit

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hub-model-reference-presigned-urls-page-through-artifacts"
GROUP = "hub-content"
SERVICES = ["sagemaker"]

# An ungated public hub model published by AWS; the reference resolves to its latest version.
_PUBLIC_MODEL = "autogluon-classification-ensemble"
_MAX_PAGES = 10
# A small page size, so the walk crosses several tokens within a bounded number of calls.
_PAGE_SIZE = 5
_MAX_SMALL_PAGES = 15


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, floor_s: float = 120.0, cap_s: float = 600.0) -> float:
    left = ctx.time_left()
    budget = cap_s if left is None else max(floor_s, min(cap_s, left - 60.0))
    return time.monotonic() + budget


def _poll(read, done, what: str, deadline: float):
    """Read until ``done(result)`` holds, raising with the last answer when the deadline passes."""
    while True:
        result = read()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold before the deadline; last read {result!r}")
        time.sleep(2)


def _delete_hub(sm, hub: str, deadline: float) -> None:
    sm.delete_hub(HubName=hub)
    while True:
        try:
            sm.describe_hub(HubName=hub)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFound":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"hub {hub} was still described after its delete")
        time.sleep(2)


def _urls(sm, hub: str, ref: str, **extra) -> list[dict]:
    """Every AuthorizedUrlConfig across the pages of one presigned-URL request."""
    configs: list[dict] = []
    token = None
    for _ in range(_MAX_PAGES):
        kwargs = dict(HubName=hub, HubContentType="ModelReference", HubContentName=ref, **extra)
        if token:
            kwargs["NextToken"] = token
        page = sm.create_hub_content_presigned_urls(**kwargs)
        configs.extend(page["AuthorizedUrlConfigs"])
        token = page.get("NextToken")
        if not token:
            return configs
    raise AssertionError(f"presigned URLs still had a NextToken after {_MAX_PAGES} pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A private hub's reference to a public model hands out presigned URLs under distinct local
    paths, and small pages walked by their tokens to the end list exactly that set.
    """
    sm = ctx.client("sagemaker")
    hub = ctx.unique_name("sim2real-behav-urlhub-")
    ref = ctx.unique_name("sim2real-behav-urlref-")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    deadline = _deadline(ctx)

    sm.create_hub(HubName=hub, HubDescription="Hub holding one model reference", Tags=tag)
    ctx.on_cleanup(_teardown(lambda: _delete_hub(sm, hub, _deadline(ctx)), "ResourceNotFound"))
    _poll(lambda: sm.describe_hub(HubName=hub), lambda r: r["HubStatus"] == "InService",
          f"hub {hub} InService", deadline)

    public_arn = (f"arn:{sm.meta.partition}:sagemaker:{ctx.region}:aws:hub-content/"
                  f"SageMakerPublicHub/Model/{_PUBLIC_MODEL}")
    sm.create_hub_content_reference(
        HubName=hub, SageMakerPublicHubContentArn=public_arn, HubContentName=ref, Tags=tag
    )
    ctx.on_cleanup(_teardown(
        lambda: sm.delete_hub_content_reference(
            HubName=hub, HubContentType="ModelReference", HubContentName=ref),
        "ResourceNotFound"))
    described = _poll(
        lambda: sm.describe_hub_content(
            HubName=hub, HubContentType="ModelReference", HubContentName=ref),
        lambda r: r["HubContentStatus"] == "Available", f"reference {ref} Available", deadline)
    version = described["HubContentVersion"]

    full = _urls(sm, hub, ref)
    assert full, "a reference to a public model produced no presigned URLs"
    paths = [c["LocalPath"] for c in full]
    assert all(paths), f"{sum(not p for p in paths)} URL config(s) carried an empty LocalPath"
    assert len(set(paths)) == len(paths), (
        f"{len(paths) - len(set(paths))} LocalPath value(s) repeated across {len(paths)} configs"
    )
    bad = [p for p, c in zip(paths, full)
           if urlsplit(c["Url"]).scheme not in ("http", "https") or not urlsplit(c["Url"]).netloc]
    assert not bad, f"{len(bad)} URL(s) were not absolute http(s) URLs, for paths {bad[:5]!r}"

    pinned = _urls(sm, hub, ref, HubContentVersion=version)
    assert sorted(c["LocalPath"] for c in pinned) == sorted(paths), (
        f"naming version {version!r} listed {len(pinned)} paths, the versionless request "
        f"{len(paths)}; the latest version must list the same files"
    )

    walked: list[str] = []
    token = None
    for page_no in range(1, _MAX_SMALL_PAGES + 1):
        kwargs = dict(HubName=hub, HubContentType="ModelReference", HubContentName=ref,
                      MaxResults=_PAGE_SIZE)
        if token:
            kwargs["NextToken"] = token
        page = sm.create_hub_content_presigned_urls(**kwargs)
        items = page["AuthorizedUrlConfigs"]
        assert len(items) <= _PAGE_SIZE, (
            f"MaxResults={_PAGE_SIZE} page {page_no} returned {len(items)} configs")
        walked.extend(c["LocalPath"] for c in items)
        token = page.get("NextToken")
        if not token:
            break
    else:
        raise AssertionError(
            f"{_PAGE_SIZE}-item pages still had a NextToken after {_MAX_SMALL_PAGES} pages, "
            f"over a full listing of {len(paths)} paths")
    assert len(set(walked)) == len(walked), (
        f"{len(walked) - len(set(walked))} LocalPath value(s) repeated across "
        f"{len(walked)} paths walked in {_PAGE_SIZE}-item pages"
    )
    assert set(walked) == set(paths), (
        f"{_PAGE_SIZE}-item pages walked {len(walked)} paths, the full listing {len(paths)}; "
        f"{len(set(walked) - set(paths))} only walked, {len(set(paths) - set(walked))} only listed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
