"""bundle-version-read-under-other-bundle-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bundle-version-read-under-other-bundle-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore-control"]

COMPONENT = "sim2realTranslator"
FOREIGN_VERSION_MESSAGE = "Configuration bundle version not found"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _make_bundle(ctx, client, prefix: str, language: str) -> tuple[str, str]:
    made = client.create_configuration_bundle(
        bundleName=ctx.unique_name(prefix),
        components={COMPONENT: {"configuration": {"target_language": language}}},
        commitMessage=f"translate into {language}",
        tags={"sim2real": CHECK},
    )
    bundle_id = made["bundleId"]
    ctx.on_cleanup(
        _teardown(
            lambda: client.delete_configuration_bundle(bundleId=bundle_id),
            "ResourceNotFoundException",
        )
    )
    return bundle_id, made["versionId"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetConfigurationBundleVersion resolves the versionId path segment only within the bundleId
    beside it: each bundle reads its own version, and a version of the other bundle is not found.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/configuration-bundles-get.html
    """
    agentcore = ctx.client("bedrock-agentcore-control")
    french_id, french_version = _make_bundle(ctx, agentcore, "sim2realfr", "fr")
    german_id, german_version = _make_bundle(ctx, agentcore, "sim2realde", "de")

    for bundle_id, version_id, language in (
        (french_id, french_version, "fr"),
        (german_id, german_version, "de"),
    ):
        read = agentcore.get_configuration_bundle_version(bundleId=bundle_id, versionId=version_id)
        assert (read["bundleId"] == bundle_id, read["versionId"] == version_id) == (True, True), (
            f"expected the {language} bundle to read back its own version under its own id"
        )
        stored = read["components"][COMPONENT]["configuration"]["target_language"]
        assert stored == language, f"expected target_language {language!r}, got {stored!r}"

    crossed = _refusal(
        lambda: agentcore.get_configuration_bundle_version(
            bundleId=german_id, versionId=french_version
        )
    )
    assert crossed == ("ResourceNotFoundException", FOREIGN_VERSION_MESSAGE), (
        f"expected the fr version read under the de bundle to answer "
        f"('ResourceNotFoundException', {FOREIGN_VERSION_MESSAGE!r}), got {crossed!r}"
    )
    crossed_back = _refusal(
        lambda: agentcore.get_configuration_bundle_version(
            bundleId=french_id, versionId=german_version
        )
    )
    assert crossed_back == ("ResourceNotFoundException", FOREIGN_VERSION_MESSAGE), (
        f"expected the de version read under the fr bundle to answer "
        f"('ResourceNotFoundException', {FOREIGN_VERSION_MESSAGE!r}), got {crossed_back!r}"
    )

    still_french = agentcore.get_configuration_bundle_version(
        bundleId=french_id, versionId=french_version
    )
    language = still_french["components"][COMPONENT]["configuration"]["target_language"]
    assert language == "fr", f"expected the fr bundle's version to stay 'fr', got {language!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
