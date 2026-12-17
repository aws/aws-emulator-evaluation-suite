"""profile-entry-without-required-capability-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "profile-entry-without-required-capability-rejected"
GROUP = "profile-entries"
SERVICES = ["cloudextensions"]

_EXTENSION = "aws:parameterstore"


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


def _refused(fn) -> dict:
    """The parsed error response ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _entries(ce, profile_id: str) -> list[dict]:
    items: list[dict] = []
    kwargs = {"profileIdentifier": profile_id}
    for _ in range(20):
        page = ce.list_profile_entries(**kwargs)
        items.extend(page["items"])
        if not page.get("nextToken"):
            return items
        kwargs["nextToken"] = page["nextToken"]
    raise AssertionError("ListProfileEntries kept returning a nextToken after 20 pages")


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Binding an extension's latest release without approving the capabilities it requires is
    refused, naming each unapproved path, and stores no entry; the same request approving them
    then succeeds on that release.
    """
    ce = ctx.client("cloudextensions")

    extension = ce.get_extension(identifier=_EXTENSION)
    capabilities = extension["configuration"].get("capabilities", [])
    required = sorted(c["id"] for c in capabilities if c.get("required"))
    assert required, f"the extension declares no required capability: {capabilities!r}"

    profile_name = ctx.unique_name("sim2real-cx-")
    profile_id = ce.create_profile(
        name=profile_name,
        description="Profile for a refused entry",
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(
        _teardown(lambda pid=profile_id: ce.delete_profile(identifier=pid),
                  "ResourceNotFoundException")
    )

    refused = _refused(
        lambda: ce.create_profile_entry(
            profileIdentifier=profile_id,
            extensionIdentifier=_EXTENSION,
            approve=[],
            tags={"sim2real": CHECK},
        )
    )
    got = (refused["Error"]["Code"], refused["Error"].get("Message"))
    assert got == ("ValidationException", "Invalid request"), f"the unapproved entry gave {got!r}"
    assert refused.get("reason") == "FIELD_VALIDATION_FAILED", (
        f"refusal reason was {refused.get('reason')!r}"
    )
    problems = sorted(
        (e["semanticError"]["problem"], e["semanticError"]["item"], e["semanticError"]["value"])
        for e in refused["errors"]
    )
    assert problems == [("REQUIRED_CAPABILITY_REQUIRES_APPROVAL", "approve", c) for c in required], (
        f"refusal details were {refused['errors']!r}, required capabilities {required!r}"
    )

    stored = _entries(ce, profile_id)
    assert stored == [], f"the refused request stored {len(stored)} entries: {stored!r}"
    lookup = _refused(
        lambda: ce.get_profile_entry(
            profileIdentifier=profile_id, identifier=_EXTENSION.split(":", 1)[1]
        )
    )
    missing = (lookup["Error"]["Code"], lookup["Error"].get("Message"))
    assert missing == ("ResourceNotFoundException", "Resource cannot be found"), (
        f"reading the refused entry by its default name gave {missing!r}"
    )

    entry = ce.create_profile_entry(
        profileIdentifier=profile_id,
        extensionIdentifier=_EXTENSION,
        approve=required,
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _teardown(
            lambda pid=profile_id, eid=entry["id"]: ce.delete_profile_entry(
                profileIdentifier=pid, identifier=eid
            ),
            "ResourceNotFoundException",
        )
    )
    assert sorted(entry["approvedCapabilities"]) == required, (
        f"the approved entry carries {sorted(entry['approvedCapabilities'])!r}, required {required!r}"
    )
    assert entry["resolvedVersion"] == extension["version"], (
        f"resolvedVersion {entry['resolvedVersion']!r}, the latest release is {extension['version']!r}"
    )
    listed = [item["id"] for item in _entries(ce, profile_id)]
    assert listed == [entry["id"]], f"after approval the profile lists {len(listed)} entries"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
