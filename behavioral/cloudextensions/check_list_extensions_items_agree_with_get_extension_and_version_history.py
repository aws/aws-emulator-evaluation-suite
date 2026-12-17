"""list-extensions-items-agree-with-get-extension-and-version-history."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "list-extensions-items-agree-with-get-extension-and-version-history"
GROUP = "extensions"
SERVICES = ["cloudextensions"]

_SHARED = ("arn", "displayName", "documentationLink", "id", "overview", "releaseNotes", "releasedAt",
           "version")


def _all(call, **kw) -> list:
    """Every item of a listing, following nextToken until AWS omits it; a reissued token fails."""
    items, token, issued = [], None, set()
    while True:
        page = call(**kw, **({"nextToken": token} if token else {}))
        items += page["items"]
        token = page.get("nextToken")
        if not token:
            return items
        assert token not in issued, "a listing handed back a nextToken it had already issued"
        issued.add(token)


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Every ListExtensions item equals GetExtension for its id, both unversioned and at the listed
    version, and is the newest entry of ListExtensionVersions, so the catalog shows latest releases.
    """
    ce = ctx.client("cloudextensions")
    listed = _all(ce.list_extensions, maxResults=1)
    assert listed, "ListExtensions returned no released extension"
    ids = [e["id"] for e in listed]
    assert len(ids) == len(set(ids)), f"ListExtensions repeated an extension id: {ids!r}"

    for item in listed:
        for kw in ({}, {"extensionVersion": item["version"]}):
            got = ce.get_extension(identifier=item["id"], **kw)
            diffs = {k: (item.get(k), got.get(k)) for k in _SHARED if item.get(k) != got.get(k)}
            assert not diffs, f"ListExtensions and GetExtension{kw or ''} disagree on {item['id']!r}: {diffs!r}"
            assert "configuration" in got, f"GetExtension{kw or ''} of {item['id']!r} has no configuration"
        history = _all(ce.list_extension_versions, identifier=item["id"])
        # ListExtensionVersions is documented to list newest first.
        versions = [h["version"] for h in history]
        assert len(versions) == len(set(versions)), f"{item['id']!r} history repeats a version: {versions!r}"
        assert versions and versions[0] == item["version"], (
            f"{item['id']!r} lists version {item['version']!r} but its history starts {versions[:3]!r}"
        )
        newest = history[0]
        diffs = {k: (item.get(k), newest.get(k)) for k in _SHARED if item.get(k) != newest.get(k)}
        assert not diffs, f"{item['id']!r} newest version entry disagrees with its listing: {diffs!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
