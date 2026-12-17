"""update-configuration-bundle-changes-only-the-bundle-in-its-path."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-configuration-bundle-changes-only-the-bundle-in-its-path"
GROUP = "state"
SERVICES = ["bedrock-agentcore-control"]

BUNDLE_ID_SHAPE = r"[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}"
VERSION_ID_SHAPE = r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}"

ID_PATTERN_MESSAGE = (
    "1 validation error detected: Value at 'bundleId' failed to satisfy constraint: "
    "Member must satisfy regular expression pattern: [a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}"
)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateConfigurationBundle versions only the bundle its bundleId path names; a sibling is untouched.

    A bundleId outside the id pattern is refused and versions nothing.
    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_UpdateConfigurationBundle.html
    """
    client = ctx.client("bedrock-agentcore-control")

    target = _create(ctx, client, "alpha")
    sibling = _create(ctx, client, "beta")

    updated = client.update_configuration_bundle(
        bundleId=target["bundleId"],
        parentVersionIds=[target["versionId"]],
        components={"routing": {"configuration": {"variant": "alpha-2"}}},
        commitMessage="second alpha variant",
    )
    assert updated["bundleId"] == target["bundleId"], (
        f"expected the update to answer for the bundle in its path, got another bundle id "
        f"(same as sibling: {updated['bundleId'] == sibling['bundleId']})"
    )
    assert re.fullmatch(VERSION_ID_SHAPE, updated["versionId"]), (
        f"versionId {updated['versionId']!r} is not a lowercase hex UUID"
    )
    assert updated["versionId"] != target["versionId"], "the update did not mint a new version"

    now_target = client.get_configuration_bundle(bundleId=target["bundleId"])
    assert now_target["versionId"] == updated["versionId"], (
        f"expected the target's latest version to be the update's {updated['versionId']!r}, got "
        f"{now_target['versionId']!r}"
    )
    variant = now_target["components"]["routing"]["configuration"]["variant"]
    assert variant == "alpha-2", f"expected the target to carry variant 'alpha-2', got {variant!r}"

    now_sibling = client.get_configuration_bundle(bundleId=sibling["bundleId"])
    assert now_sibling["versionId"] == sibling["versionId"], (
        f"the sibling bundle moved from {sibling['versionId']!r} to {now_sibling['versionId']!r}"
    )
    variant = now_sibling["components"]["routing"]["configuration"]["variant"]
    assert variant == "beta-1", f"expected the sibling to keep variant 'beta-1', got {variant!r}"
    sibling_versions = _version_ids(client, sibling["bundleId"])
    assert sibling_versions == {sibling["versionId"]}, (
        f"expected the sibling to hold only its first version, got {len(sibling_versions)} versions"
    )
    target_versions = _version_ids(client, target["bundleId"])
    assert target_versions == {target["versionId"], updated["versionId"]}, (
        f"expected the target to hold exactly its two versions, got {len(target_versions)} versions"
    )

    malformed = target["bundleName"]
    try:
        resp = client.update_configuration_bundle(
            bundleId=malformed,
            parentVersionIds=[updated["versionId"]],
            components={"routing": {"configuration": {"variant": "alpha-3"}}},
            commitMessage="addressed by name",
        )
    except ClientError as err:
        got = (err.response["Error"]["Code"], err.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"expected a name without the id suffix to be refused, got {resp!r}")
    assert got == ("ValidationException", ID_PATTERN_MESSAGE), (
        f"expected ValidationException {ID_PATTERN_MESSAGE!r}, got {got!r}"
    )
    still = client.get_configuration_bundle(bundleId=target["bundleId"])
    assert still["versionId"] == updated["versionId"], (
        f"the refused update still moved the target to {still['versionId']!r}"
    )


def _create(ctx, client, label: str) -> dict:
    name = ctx.unique_name(f"sim2real_cbu_{label}_")
    resp = client.create_configuration_bundle(
        bundleName=name,
        components={"routing": {"configuration": {"variant": f"{label}-1"}}},
        tags={"sim2real": CHECK},
    )
    bundle_id = resp["bundleId"]
    ctx.on_cleanup(_teardown(lambda: client.delete_configuration_bundle(bundleId=bundle_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(BUNDLE_ID_SHAPE, bundle_id), f"bundleId {bundle_id!r} is outside the id pattern"
    assert re.fullmatch(VERSION_ID_SHAPE, resp["versionId"]), (
        f"versionId {resp['versionId']!r} is not a lowercase hex UUID"
    )
    return {"bundleId": bundle_id, "versionId": resp["versionId"], "bundleName": name}


def _version_ids(client, bundle_id: str) -> set:
    ids, token = set(), None
    while True:
        kwargs = {"bundleId": bundle_id}
        if token:
            kwargs["nextToken"] = token
        page = client.list_configuration_bundle_versions(**kwargs)
        ids.update(v["versionId"] for v in page["versions"])
        token = page.get("nextToken")
        if not token:
            return ids


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
