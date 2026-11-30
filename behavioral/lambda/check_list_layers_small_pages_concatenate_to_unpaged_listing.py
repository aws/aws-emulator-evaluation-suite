"""list-layers-small-pages-concatenate-to-unpaged-listing."""
from __future__ import annotations

import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-layers-small-pages-concatenate-to-unpaged-listing"
GROUP = "layers"
SERVICES = ["lambda"]

_RUNTIME = "ruby3.4"
_PAGE_CAP = 40


def _archive(label: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("ruby/lib/label.rb", f"LABEL = '{label}'\n")
    return buf.getvalue()


def _unless_gone(undo):
    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return go


def _paged(lam, size: int) -> list:
    """Every ListLayers item for the runtime, following NextMarker with MaxItems=``size``."""
    items, marker = [], None
    for _ in range(_PAGE_CAP):
        kwargs = {"CompatibleRuntime": _RUNTIME, "MaxItems": size}
        if marker:
            kwargs["Marker"] = marker
        page = lam.list_layers(**kwargs)
        assert len(page["Layers"]) <= size, (
            f"a MaxItems={size} page held {len(page['Layers'])} layers"
        )
        items.extend(page["Layers"])
        marker = page.get("NextMarker")
        if not marker:
            return items
    raise AssertionError(f"ListLayers still returned a NextMarker after {_PAGE_CAP} pages")


def _unpaged(lam) -> list:
    items, marker = [], None
    for _ in range(_PAGE_CAP):
        kwargs = {"CompatibleRuntime": _RUNTIME}
        if marker:
            kwargs["Marker"] = marker
        page = lam.list_layers(**kwargs)
        items.extend(page["Layers"])
        marker = page.get("NextMarker")
        if not marker:
            return items
    raise AssertionError(f"the default-size listing did not end within {_PAGE_CAP} pages")


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListLayers read one item per page concatenates to the default-size listing with no layer
    twice, and each layer appears once with its newest version as LatestMatchingVersion.
    """
    lam = ctx.client("lambda")
    names = [ctx.unique_name(f"sim2real-lyrpage-{i}-") for i in range(3)]
    latest = {}
    for name in names:
        out = lam.publish_layer_version(
            LayerName=name, Description="paging subject", CompatibleRuntimes=[_RUNTIME],
            Content={"ZipFile": _archive(name)},
        )
        ctx.on_cleanup(_unless_gone(
            lambda n=name, v=out["Version"]: lam.delete_layer_version(LayerName=n, VersionNumber=v)
        ))
        latest[name] = out["Version"]
    newer = lam.publish_layer_version(
        LayerName=names[0], Description="paging subject, newer", CompatibleRuntimes=[_RUNTIME],
        Content={"ZipFile": _archive("newer")},
    )
    ctx.on_cleanup(_unless_gone(
        lambda v=newer["Version"]: lam.delete_layer_version(LayerName=names[0], VersionNumber=v)
    ))
    assert newer["Version"] == latest[names[0]] + 1, (
        f"second publish produced version {newer['Version']!r} after {latest[names[0]]!r}"
    )
    latest[names[0]] = newer["Version"]
    own = set(names)

    whole = [l for l in _unpaged(lam) if l["LayerName"] in own]
    single = [l for l in _paged(lam, 1) if l["LayerName"] in own]

    whole_names = [l["LayerName"] for l in whole]
    single_names = [l["LayerName"] for l in single]
    assert sorted(whole_names) == sorted(names), (
        f"the default listing held {len(whole_names)} of the 3 created layers"
    )
    assert len(single_names) == len(set(single_names)), (
        f"one-item pages repeated a layer: {len(single_names)} items, {len(set(single_names))} distinct"
    )
    assert sorted(single_names) == sorted(whole_names), (
        f"one-item pages yielded {len(single_names)} created layers, default listing {len(whole_names)}"
    )
    for label, listing in (("default", whole), ("one-item", single)):
        for item in listing:
            got = item["LatestMatchingVersion"]["Version"]
            want = latest[item["LayerName"]]
            assert got == want, (
                f"{label} listing gives LatestMatchingVersion {got!r} for a layer whose newest is {want!r}"
            )
            assert item["LatestMatchingVersion"]["CompatibleRuntimes"] == [_RUNTIME], (
                f"{label} listing runtimes {item['LatestMatchingVersion']['CompatibleRuntimes']!r}"
            )

    lam.delete_layer_version(LayerName=names[1], VersionNumber=latest[names[1]])
    remaining = sorted(l["LayerName"] for l in _paged(lam, 1) if l["LayerName"] in own)
    assert remaining == sorted([names[0], names[2]]), (
        f"after deleting one layer's only version, one-item pages list {len(remaining)} created "
        f"layers, expected the other 2"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
