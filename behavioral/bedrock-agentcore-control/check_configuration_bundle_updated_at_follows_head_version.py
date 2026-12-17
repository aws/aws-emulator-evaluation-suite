"""configuration-bundle-updated-at-follows-head-version."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-bundle-updated-at-follows-head-version"
GROUP = "timestamps"
SERVICES = ["bedrock-agentcore-control"]

_KEY = "sim2realClockComponent"
_BUNDLE_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}")
_VERSION_ID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")


def _bundle_name(ctx) -> str:
    """Bundle names allow letters, digits and underscores only."""
    raw = ctx.unique_name("sim2realUpdatedAt")
    return "".join(ch for ch in raw if ch.isalnum() or ch == "_")[:60]


def _remove_bundle(control, bundle_id: str) -> None:
    """Delete the bundle and wait until a read answers not-found; other errors raise."""
    try:
        control.delete_configuration_bundle(bundleId=bundle_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 120.0
    while True:
        try:
            control.get_configuration_bundle(bundleId=bundle_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("bundle still readable 120 s after its delete")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetConfigurationBundle's updatedAt equals the head version's versionCreatedAt while createdAt
    keeps the bundle's birth; GetConfigurationBundleVersion carries versionCreatedAt and no updatedAt.
    """
    control = ctx.client("bedrock-agentcore-control")

    created = control.create_configuration_bundle(
        bundleName=_bundle_name(ctx),
        components={_KEY: {"configuration": {"revision": 1}}},
        commitMessage="revision one",
        tags={"sim2real": CHECK},
    )
    bundle_id = created["bundleId"]
    ctx.on_cleanup(lambda bid=bundle_id: _remove_bundle(control, bid))
    assert _BUNDLE_ID.fullmatch(bundle_id), f"bundleId of {len(bundle_id)} chars breaks its pattern"
    v1 = created["versionId"]
    assert _VERSION_ID.fullmatch(v1), f"the created versionId {v1!r} is not a lowercase UUID"

    before = control.get_configuration_bundle(bundleId=bundle_id)
    assert before["versionId"] == v1, f"head is {before['versionId']!r} right after the create"
    born = before["createdAt"]
    first_touch = before["updatedAt"]
    assert first_touch >= born, (
        f"a fresh bundle reports updatedAt {first_touch.isoformat()} before createdAt {born.isoformat()}"
    )

    updated = control.update_configuration_bundle(
        bundleId=bundle_id,
        components={_KEY: {"configuration": {"revision": 2}}},
        parentVersionIds=[v1],
        commitMessage="revision two",
    )
    v2 = updated["versionId"]
    assert _VERSION_ID.fullmatch(v2), f"the updated versionId {v2!r} is not a lowercase UUID"

    after = control.get_configuration_bundle(bundleId=bundle_id)
    assert after["versionId"] == v2, f"head is {after['versionId']!r}, expected the updated version"
    assert after["createdAt"] == born, (
        f"createdAt moved from {born.isoformat()} to {after['createdAt'].isoformat()} on update"
    )
    assert after["updatedAt"] > first_touch, (
        f"updatedAt stayed at {after['updatedAt'].isoformat()} after a new version was committed "
        f"(was {first_touch.isoformat()})"
    )

    old = control.get_configuration_bundle_version(bundleId=bundle_id, versionId=v1)
    new = control.get_configuration_bundle_version(bundleId=bundle_id, versionId=v2)
    for label, ver in (("first", old), ("second", new)):
        assert "updatedAt" not in ver, (
            f"GetConfigurationBundleVersion of the {label} version returned updatedAt "
            f"{ver['updatedAt']!r}; only the bundle read carries it"
        )
        assert ver["createdAt"] == born, (
            f"the {label} version reports bundle createdAt {ver['createdAt'].isoformat()}, "
            f"expected {born.isoformat()}"
        )
    assert old["versionCreatedAt"] < new["versionCreatedAt"], (
        f"versionCreatedAt is not increasing: first {old['versionCreatedAt'].isoformat()}, "
        f"second {new['versionCreatedAt'].isoformat()}"
    )
    assert after["updatedAt"] == new["versionCreatedAt"], (
        f"bundle updatedAt {after['updatedAt'].isoformat()} is not the head version's "
        f"versionCreatedAt {new['versionCreatedAt'].isoformat()}"
    )
    assert first_touch == old["versionCreatedAt"], (
        f"the fresh bundle's updatedAt {first_touch.isoformat()} is not its first version's "
        f"versionCreatedAt {old['versionCreatedAt'].isoformat()}"
    )
    assert new["components"][_KEY]["configuration"] == {"revision": 2}, (
        f"the second version holds {new['components'][_KEY]['configuration']!r}"
    )
    assert old["components"][_KEY]["configuration"] == {"revision": 1}, (
        f"the first version holds {old['components'][_KEY]['configuration']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
