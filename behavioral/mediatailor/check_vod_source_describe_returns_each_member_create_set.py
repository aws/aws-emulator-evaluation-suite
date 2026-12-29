"""vod-source-describe-returns-each-member-create-set."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vod-source-describe-returns-each-member-create-set"
GROUP = "source-location-content"
SERVICES = ["mediatailor"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until_found(ctx, read):
    """Read until the new VOD source is visible, raising when the deadline passes."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(60.0, left - 60.0))
    while True:
        try:
            return read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError("the created VOD source never became readable")
        time.sleep(1.0)


def _package_set(configs) -> list:
    return sorted((c["SourceGroup"], c["Type"], c["Path"]) for c in configs)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A VOD source reads back with the name, source location, package configurations and tags
    it was created with, in DescribeVodSource, ListVodSources and ListTagsForResource alike.
    """
    mt = ctx.client("mediatailor")
    location = ctx.unique_name("sim2real-mt-loc-")
    vod = ctx.unique_name("sim2real-mt-vod-")

    mt.create_source_location(
        SourceLocationName=location,
        HttpConfiguration={"BaseUrl": "https://example.com"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda n=location: mt.delete_source_location(SourceLocationName=n),
        "NotFoundException",
    ))

    packages = [
        {"SourceGroup": "hls-main", "Type": "HLS", "Path": "/titles/feature/index.m3u8"},
        {"SourceGroup": "dash-main", "Type": "DASH", "Path": "/titles/feature/index.mpd"},
    ]
    want_tags = {"sim2real": CHECK, "catalog-shelf": "documentary"}
    created = mt.create_vod_source(
        SourceLocationName=location,
        VodSourceName=vod,
        HttpPackageConfigurations=packages,
        Tags=want_tags,
    )
    ctx.on_cleanup(_teardown(
        lambda n=location, v=vod: mt.delete_vod_source(SourceLocationName=n, VodSourceName=v),
        "NotFoundException",
    ))
    arn = created["Arn"]
    assert arn.endswith(f":vodSource/{location}/{vod}"), (
        f"the create returned an ARN of shape {arn.rsplit(':', 1)[-1]!r}, "
        f"expected vodSource/<location>/<name>"
    )

    got = _until_found(
        ctx, lambda: mt.describe_vod_source(SourceLocationName=location, VodSourceName=vod)
    )
    assert got["VodSourceName"] == vod, f"VodSourceName read back as {got['VodSourceName']!r}"
    assert got["SourceLocationName"] == location, (
        f"SourceLocationName read back as {got['SourceLocationName']!r}"
    )
    assert got["Arn"] == arn, "DescribeVodSource returned a different ARN from the create"
    assert _package_set(got["HttpPackageConfigurations"]) == _package_set(packages), (
        f"HttpPackageConfigurations read back as {got['HttpPackageConfigurations']!r}, "
        f"expected {packages!r}"
    )
    assert got["Tags"] == want_tags, f"Tags read back as {got['Tags']!r}, expected {want_tags!r}"

    # The listing may show the new VOD source a moment after the describe does.
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(60.0, left - 60.0))
    while True:
        listed = [
            item
            for page in mt.get_paginator("list_vod_sources").paginate(SourceLocationName=location)
            for item in page["Items"]
        ]
        if listed or time.monotonic() > deadline:
            break
        time.sleep(1.0)
    assert [i["VodSourceName"] for i in listed] == [vod], (
        f"ListVodSources in the location returned {[i['VodSourceName'] for i in listed]!r}"
    )
    assert _package_set(listed[0]["HttpPackageConfigurations"]) == _package_set(packages), (
        f"ListVodSources carries package configurations "
        f"{listed[0]['HttpPackageConfigurations']!r}, expected {packages!r}"
    )
    assert listed[0]["SourceLocationName"] == location, (
        f"ListVodSources carries SourceLocationName {listed[0]['SourceLocationName']!r}"
    )
    assert listed[0]["Arn"] == arn, "ListVodSources returned a different ARN from the create"
    assert listed[0].get("Tags") == want_tags, (
        f"ListVodSources carries Tags {listed[0].get('Tags')!r}, expected {want_tags!r}"
    )

    tagged = mt.list_tags_for_resource(ResourceArn=arn)["Tags"]
    assert tagged == want_tags, f"ListTagsForResource returned {tagged!r}, expected {want_tags!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
