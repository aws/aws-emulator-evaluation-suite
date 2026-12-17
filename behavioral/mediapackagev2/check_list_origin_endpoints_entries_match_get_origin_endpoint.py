"""list-origin-endpoints-entries-match-get-origin-endpoint."""
from __future__ import annotations

import re
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-origin-endpoints-entries-match-get-origin-endpoint"
GROUP = "representation"
SERVICES = ["mediapackagev2"]

_SCALARS = (
    "Arn",
    "ChannelGroupName",
    "ChannelName",
    "OriginEndpointName",
    "ContainerType",
    "Description",
    "CreatedAt",
    "ModifiedAt",
    "ForceEndpointErrorConfiguration",
    "UriSeparator",
    "StreamNameOutputMode",
)
_MANIFEST_KEYS = {
    "HlsManifests": ("ManifestName", "ChildManifestName", "Url"),
    "LowLatencyHlsManifests": ("ManifestName", "ChildManifestName", "Url"),
    "DashManifests": ("ManifestName", "Url"),
    "MssManifests": ("ManifestName", "Url"),
}
_SUFFIX = {"HlsManifests": ".m3u8", "LowLatencyHlsManifests": ".m3u8", "DashManifests": ".mpd"}


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _view(endpoint: dict) -> dict:
    """The members a ListOriginEndpoints entry carries, projected from either answer."""
    out = {k: endpoint.get(k) for k in _SCALARS}
    for field, keys in _MANIFEST_KEYS.items():
        out[field] = sorted(
            (tuple(m.get(k) for k in keys) for m in endpoint.get(field) or []),
            key=lambda t: t[0],
        )
    return out


def _listed(mp, group: str, channel: str) -> dict:
    """Every ListOriginEndpoints entry of the channel keyed by endpoint name, across pages."""
    out = {}
    for page in mp.get_paginator("list_origin_endpoints").paginate(
        ChannelGroupName=group, ChannelName=channel, PaginationConfig={"PageSize": 1}
    ):
        for item in page.get("Items", []):
            out[item["OriginEndpointName"]] = item
    return out


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListOriginEndpoints and GetOriginEndpoint agree for a TS and a CMAF endpoint and carry the
    created Arn, the manifest and child manifest names sent, and playback URLs whose path names
    the group, channel, endpoint and manifest.
    """
    mp = ctx.client("mediapackagev2")
    left = ctx.time_left()
    left = 240.0 if left is None else left
    budget = max(5.0, min(60.0, left / 4))

    group = ctx.unique_name("sim2real-oelist-")
    mp.create_channel_group(ChannelGroupName=group, Tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda g=group: mp.delete_channel_group(ChannelGroupName=g),
                  "ResourceNotFoundException")
    )
    channel = ctx.unique_name("sim2real-oesrc-")
    mp.create_channel(ChannelGroupName=group, ChannelName=channel, Tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda c=channel: mp.delete_channel(ChannelGroupName=group, ChannelName=c),
                  "ResourceNotFoundException")
    )

    ts_name = ctx.unique_name("sim2real-tsout-")
    cmaf_name = ctx.unique_name("sim2real-cmafout-")
    specs = {
        ts_name: {
            "ContainerType": "TS",
            "Description": "Transport stream output for set-top boxes",
            "HlsManifests": [{"ManifestName": "main", "ChildManifestName": "rendition"}],
        },
        cmaf_name: {
            "ContainerType": "CMAF",
            "Description": "CMAF output for web players",
            "DashManifests": [{"ManifestName": "stream"}],
            "LowLatencyHlsManifests": [{"ManifestName": "lowlat", "ChildManifestName": "lowlatchild"}],
        },
    }
    arns = {}
    for name, spec in specs.items():
        created = mp.create_origin_endpoint(
            ChannelGroupName=group,
            ChannelName=channel,
            OriginEndpointName=name,
            Tags={"sim2real": CHECK},
            **spec,
        )
        ctx.on_cleanup(
            _teardown(
                lambda n=name: mp.delete_origin_endpoint(
                    ChannelGroupName=group, ChannelName=channel, OriginEndpointName=n
                ),
                "ResourceNotFoundException",
            )
        )
        assert re.fullmatch(
            rf"arn:[^:]+:mediapackagev2:{re.escape(ctx.region)}:{ctx.account}:channelGroup/"
            rf"{re.escape(group)}/channel/{re.escape(channel)}/originEndpoint/{re.escape(name)}",
            created["Arn"],
        ), f"CreateOriginEndpoint returned an Arn of an unexpected form: {created['Arn']!r}"
        arns[name] = created["Arn"]

    deadline = time.monotonic() + budget
    while True:
        gets = {
            n: mp.get_origin_endpoint(ChannelGroupName=group, ChannelName=channel, OriginEndpointName=n)
            for n in specs
        }
        get_views = {n: _view(g) for n, g in gets.items()}
        list_views = {n: _view(i) for n, i in _listed(mp, group, channel).items()}
        if list_views == get_views:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListOriginEndpoints entries {list_views!r} never matched "
                f"GetOriginEndpoint {get_views!r}"
            )
        time.sleep(1.0)

    for name, spec in specs.items():
        view = get_views[name]
        assert view["Arn"] == arns[name], (
            "GetOriginEndpoint Arn differs from the Arn CreateOriginEndpoint returned"
        )
        assert list_views[name]["Arn"] == arns[name], (
            "ListOriginEndpoints Arn differs from the Arn CreateOriginEndpoint returned"
        )
        assert view["ContainerType"] == spec["ContainerType"], (
            f"endpoint ContainerType reads back {view['ContainerType']!r}, "
            f"expected {spec['ContainerType']!r}"
        )
        assert view["Description"] == spec["Description"], (
            f"endpoint Description reads back {view['Description']!r}, expected {spec['Description']!r}"
        )
        for field, keys in _MANIFEST_KEYS.items():
            sent = sorted(
                (tuple(m.get(k) for k in keys[:-1]) for m in spec.get(field, [])),
                key=lambda t: t[0],
            )
            got = [m[:-1] for m in view[field]]
            assert got == sent, f"{field} read back {got!r}, expected {sent!r}"
            for manifest in view[field]:
                url = manifest[-1]
                parsed = urlparse(url or "")
                tail = f"/{group}/{channel}/{name}/{manifest[0]}{_SUFFIX[field]}"
                assert parsed.scheme == "https" and parsed.path.endswith(tail), (
                    f"{field} entry {manifest[0]!r} has playback URL {url!r}, "
                    f"expected an https URL whose path ends {tail!r}"
                )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
