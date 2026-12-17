"""profile-entry-resolves-selector-release-and-declared-defaults."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "profile-entry-resolves-selector-release-and-declared-defaults"
GROUP = "profile-entries"
SERVICES = ["cloudextensions"]

_EXTENSION = "aws:parameterstore"
_SELECTOR = "1.x.x"
_POLICY = {"updateStrategy": "AUTOMATIC", "versionSelector": _SELECTOR}
_SCALAR_KINDS = ("string", "integer", "float", "boolean")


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _semver(text: str) -> tuple[int, int, int]:
    major, minor, patch = (int(part) for part in text.split("."))
    return major, minor, patch


def _matching_versions(ce) -> list[str]:
    """Every released version of the extension that the selector admits, across all pages."""
    found: list[str] = []
    kwargs = {"identifier": _EXTENSION, "versionSelector": _SELECTOR}
    for _ in range(20):
        page = ce.list_extension_versions(**kwargs)
        found.extend(item["version"] for item in page["items"])
        if not page.get("nextToken"):
            return found
        kwargs["nextToken"] = page["nextToken"]
    raise AssertionError("ListExtensionVersions kept returning a nextToken after 20 pages")


def _entry_ids(ce, profile_id: str) -> list[str]:
    ids: list[str] = []
    kwargs = {"profileIdentifier": profile_id}
    for _ in range(20):
        page = ce.list_profile_entries(**kwargs)
        ids.extend(item["id"] for item in page["items"])
        if not page.get("nextToken"):
            return ids
        kwargs["nextToken"] = page["nextToken"]
    raise AssertionError("ListProfileEntries kept returning a nextToken after 20 pages")


def _entry_count(ce, ctx, profile_id: str, want: int) -> int:
    """The profile's entryCount, re-read until it equals ``want`` or the budget ends."""
    left = ctx.time_left()
    budget_s = 60.0 if left is None else max(10.0, min(60.0, left - 30.0))
    deadline = time.monotonic() + budget_s
    while True:
        count = ce.get_profile(identifier=profile_id)["entryCount"]
        if count == want or time.monotonic() > deadline:
            return count
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c1", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An entry tracking a version selector keeps that policy, resolves to a release the selector
    admits, takes the extension's declared setting defaults and required capabilities, reads back
    by name, counts on its profile, and after deletion is gone from every read.
    """
    ce = ctx.client("cloudextensions")

    extension = ce.get_extension(identifier=_EXTENSION)
    config = extension["configuration"]
    required = sorted(c["id"] for c in config.get("capabilities", []) if c.get("required"))
    defaults = {}
    for setting in config.get("settings", []):
        definition = setting["definition"]
        for kind in _SCALAR_KINDS:
            if kind in definition and "default" in definition[kind]:
                defaults[setting["id"]] = definition[kind]["default"]
    assert defaults, f"the extension declares no scalar setting defaults: {config.get('settings')!r}"

    versions = _matching_versions(ce)
    assert versions, f"no released version of {_EXTENSION} matches {_SELECTOR!r}"
    off_selector = [v for v in versions if _semver(v)[0] != 1]
    assert not off_selector, f"selector {_SELECTOR!r} admitted other majors: {off_selector!r}"

    profile_name = ctx.unique_name("sim2real-cx-")
    profile = ce.create_profile(
        name=profile_name,
        description="Profile whose entry tracks a major version",
        tags={"sim2real": CHECK},
    )
    profile_id = profile["id"]
    ctx.on_cleanup(
        _teardown(lambda pid=profile_id: ce.delete_profile(identifier=pid),
                  "ResourceNotFoundException")
    )
    assert profile["entryCount"] == 0, f"a new profile reported entryCount {profile['entryCount']!r}"

    entry = ce.create_profile_entry(
        profileIdentifier=profile_id,
        extensionIdentifier=_EXTENSION,
        versionPolicy=_POLICY,
        approve=required,
        tags={"sim2real": CHECK},
    )
    entry_id = entry["id"]
    ctx.on_cleanup(
        _teardown(
            lambda pid=profile_id, eid=entry_id: ce.delete_profile_entry(
                profileIdentifier=pid, identifier=eid
            ),
            "ResourceNotFoundException",
        )
    )

    default_name = _EXTENSION.split(":", 1)[1]
    assert entry["name"] == default_name, (
        f"an unnamed entry was named {entry['name']!r}, not the extension's name {default_name!r}"
    )
    assert (entry["profileId"], entry["profileName"]) == (profile_id, profile_name), (
        f"entry names profile {entry['profileName']!r}, not the profile it was created in"
    )
    assert entry["versionPolicy"] == _POLICY, (
        f"the entry's versionPolicy is {entry['versionPolicy']!r}, it was created with {_POLICY!r}"
    )
    resolved = entry["resolvedVersion"]
    assert resolved in versions, (
        f"resolvedVersion {resolved!r} is not among the releases {_SELECTOR!r} admits: {versions!r}"
    )
    assert entry["latestVersion"] == extension["version"], (
        f"latestVersion {entry['latestVersion']!r}, GetExtension reports {extension['version']!r}"
    )
    assert entry["effectiveSettings"] == defaults, (
        f"effectiveSettings {entry['effectiveSettings']!r}, declared defaults {defaults!r}"
    )
    assert sorted(entry["approvedCapabilities"]) == required, (
        f"approved {sorted(entry['approvedCapabilities'])!r}, required {required!r}"
    )

    by_name = ce.get_profile_entry(profileIdentifier=profile_name, identifier=default_name)
    assert (by_name["id"], by_name["resolvedVersion"]) == (entry_id, resolved), (
        f"read by names gave resolvedVersion {by_name['resolvedVersion']!r}, expected {resolved!r}"
    )
    assert by_name["versionPolicy"] == _POLICY, (
        f"read by names gave versionPolicy {by_name['versionPolicy']!r}, expected {_POLICY!r}"
    )
    listed = _entry_ids(ce, profile_id)
    assert listed == [entry_id], f"the profile lists {len(listed)} entries, expected only the new one"
    count = _entry_count(ce, ctx, profile_id, 1)
    assert count == 1, f"profile entryCount is {count!r} after one entry was added"

    ce.delete_profile_entry(profileIdentifier=profile_id, identifier=entry_id)

    got = _refusal(lambda: ce.get_profile_entry(profileIdentifier=profile_id, identifier=entry_id))
    assert got == ("ResourceNotFoundException", "Resource cannot be found"), (
        f"reading the deleted entry gave {got!r}"
    )
    again = _refusal(
        lambda: ce.delete_profile_entry(profileIdentifier=profile_id, identifier=entry_id)
    )
    assert again == ("ResourceNotFoundException", "Resource cannot be found"), (
        f"deleting the deleted entry again gave {again!r}"
    )
    remaining = _entry_ids(ce, profile_id)
    assert remaining == [], f"the profile still lists {len(remaining)} entries after the delete"
    count = _entry_count(ce, ctx, profile_id, 0)
    assert count == 0, f"profile entryCount is {count!r} after its only entry was deleted"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
