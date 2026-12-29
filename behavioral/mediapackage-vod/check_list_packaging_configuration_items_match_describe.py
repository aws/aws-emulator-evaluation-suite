"""list-packaging-configuration-items-match-describe."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-packaging-configuration-items-match-describe"
GROUP = "listing"
SERVICES = ["mediapackage-vod"]

_FIELDS = (
    "Arn", "CmafPackage", "CreatedAt", "DashPackage", "HlsPackage",
    "Id", "MssPackage", "PackagingGroupId", "Tags",
)

# One configuration per packaging format, each with its own tag value.
_FORMATS = {
    "hls": {"HlsPackage": {"HlsManifests": [{"ManifestName": "hlsmain", "AdMarkers": "SCTE35_ENHANCED"}],
                           "SegmentDurationSeconds": 6}},
    "dash": {"DashPackage": {"DashManifests": [{"ManifestName": "dashmain", "ManifestLayout": "COMPACT"}],
                             "PeriodTriggers": ["ADS"], "SegmentTemplateFormat": "TIME_WITH_TIMELINE"}},
    "cmaf": {"CmafPackage": {"HlsManifests": [{"ManifestName": "cmafmain", "RepeatExtXKey": True}],
                             "IncludeEncoderConfigurationInSegments": True}},
    "mss": {"MssPackage": {"MssManifests": [{"ManifestName": "mssmain"}], "SegmentDurationSeconds": 4}},
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listed(mpv, group_id: str) -> dict:
    """Every ListPackagingConfigurations item under ``group_id``, keyed by Id, across all pages."""
    items = {}
    for page in mpv.get_paginator("list_packaging_configurations").paginate(
        PackagingGroupId=group_id, PaginationConfig={"PageSize": 2}
    ):
        for item in page["PackagingConfigurations"]:
            items[item["Id"]] = item
    return items


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each ListPackagingConfigurations item equals DescribePackagingConfiguration of the same id
    on every field, for an HLS, DASH, CMAF and MSS configuration, so either read can be trusted.
    """
    mpv = ctx.client("mediapackage-vod")
    group_id = ctx.unique_name("sim2real-behav-mpvlist-grp-")

    mpv.create_packaging_group(Id=group_id, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group_id: mpv.delete_packaging_group(Id=g), "NotFoundException"))

    wanted = {}
    for fmt, package in _FORMATS.items():
        config_id = ctx.unique_name(f"sim2real-behav-mpvlist-{fmt}-")
        mpv.create_packaging_configuration(
            Id=config_id, PackagingGroupId=group_id, Tags={"sim2real": CHECK, "format": fmt}, **package
        )
        ctx.on_cleanup(_teardown(
            lambda c=config_id: mpv.delete_packaging_configuration(Id=c), "NotFoundException"
        ))
        wanted[config_id] = fmt

    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(5.0, min(120.0, left - 60.0)))
    listed = _listed(mpv, group_id)
    while set(listed) != set(wanted) and time.monotonic() < deadline:
        time.sleep(2)
        listed = _listed(mpv, group_id)
    assert set(listed) == set(wanted), (
        f"listing under the group held {sorted(listed)!r}, expected exactly {sorted(wanted)!r}"
    )

    for config_id, fmt in wanted.items():
        described = mpv.describe_packaging_configuration(Id=config_id)
        described.pop("ResponseMetadata", None)
        item = listed[config_id]
        assert set(item) == set(described), (
            f"{fmt}: list item keys {sorted(item)!r} differ from describe keys {sorted(described)!r}"
        )
        for field in _FIELDS:
            assert item.get(field) == described.get(field), (
                f"{fmt}: {field} listed as {item.get(field)!r} but described as {described.get(field)!r}"
            )
        package_key = next(k for k in _FORMATS[fmt])
        assert package_key in described, f"{fmt}: describe carries no {package_key}: {sorted(described)!r}"
        others = [k for k in ("HlsPackage", "DashPackage", "CmafPackage", "MssPackage")
                  if k != package_key and k in described]
        assert others == [], f"{fmt}: describe also carries {others!r}"
        assert described["PackagingGroupId"] == group_id, (
            f"{fmt}: PackagingGroupId was {described['PackagingGroupId']!r}"
        )
        assert described["Tags"] == {"sim2real": CHECK, "format": fmt}, (
            f"{fmt}: tags were {described['Tags']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
