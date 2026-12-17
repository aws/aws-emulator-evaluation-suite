"""bundle-version-read-under-another-bundle-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bundle-version-read-under-another-bundle-rejected"
GROUP = "versioning"
SERVICES = ["bedrock-agentcore-control"]


def _bundle_safe(ctx, stem: str) -> str:
    """A unique bundle name; bundle names allow letters, digits and underscores only."""
    return ctx.unique_name(stem).replace("-", "_")


def _refusal(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the error ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _version_ids(acc, bundle_id: str) -> set[str]:
    seen: set[str] = set()
    kwargs: dict = {"bundleId": bundle_id}
    while True:
        page = acc.list_configuration_bundle_versions(**kwargs)
        seen.update(v["versionId"] for v in page["versions"])
        if not page.get("nextToken"):
            return seen
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A version is addressed through the bundle in the request path: one bundle's version id read
    under a second live bundle is not found there, while each bundle still serves its own version.
    """
    acc = ctx.client("bedrock-agentcore-control")

    owner = acc.create_configuration_bundle(
        bundleName=_bundle_safe(ctx, "sim2real-own-"),
        components={"routing": {"configuration": {"model": "alpha", "weight": 3}}},
        commitMessage="owner baseline",
        tags={"sim2real": CHECK},
    )
    owner_id, owner_version = owner["bundleId"], owner["versionId"]
    ctx.on_cleanup(_teardown(
        lambda: acc.delete_configuration_bundle(bundleId=owner_id), "ResourceNotFoundException"))

    other = acc.create_configuration_bundle(
        bundleName=_bundle_safe(ctx, "sim2real-oth-"),
        components={"routing": {"configuration": {"model": "beta", "weight": 7}}},
        commitMessage="other baseline",
        tags={"sim2real": CHECK},
    )
    other_id, other_version = other["bundleId"], other["versionId"]
    ctx.on_cleanup(_teardown(
        lambda: acc.delete_configuration_bundle(bundleId=other_id), "ResourceNotFoundException"))
    assert owner_version != other_version, (
        f"two bundles were given the same initial version id {owner_version!r}"
    )

    mine = acc.get_configuration_bundle_version(bundleId=owner_id, versionId=owner_version)
    assert mine["bundleId"] == owner_id, f"own read reported bundleId {mine['bundleId']!r}"
    assert mine["components"]["routing"]["configuration"] == {"model": "alpha", "weight": 3}, (
        f"the owner's version holds {mine['components']!r}"
    )

    code, message, status = _refusal(
        lambda: acc.get_configuration_bundle_version(bundleId=other_id, versionId=owner_version)
    )
    assert (code, message) == ("ResourceNotFoundException", "Configuration bundle version not found"), (
        f"reading one bundle's version under another bundle gave {code!r} {message!r}"
    )
    assert status == 404, f"the cross-bundle version read answered HTTP {status!r}, not 404"

    listed = _version_ids(acc, other_id)
    assert listed == {other_version}, (
        f"the second bundle lists versions {sorted(listed)!r}, expected only its own one"
    )
    theirs = acc.get_configuration_bundle_version(bundleId=other_id, versionId=other_version)
    assert theirs["components"]["routing"]["configuration"] == {"model": "beta", "weight": 7}, (
        f"the second bundle's own version holds {theirs['components']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
