"""get-bundle-malformed-branch-and-version-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-bundle-malformed-branch-and-version-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore-control"]

COMPONENT = "sim2realSummarizer"
BRANCH_PATTERN_MESSAGE = (
    "1 validation error detected: Value at 'branchName' failed to satisfy constraint: "
    "Member must satisfy regular expression pattern: [a-zA-Z][a-zA-Z0-9_/-]{0,127}"
)
VERSION_PATTERN_MESSAGE = (
    "1 validation error detected: Value at 'versionId' failed to satisfy constraint: "
    "Member must satisfy regular expression pattern: "
    "[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}"
)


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On a bundle that exists, GetConfigurationBundle with a branchName starting with a digit and
    GetConfigurationBundleVersion with an uppercased versionId answer ValidationException.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/configuration-bundles-get.html
    """
    agentcore = ctx.client("bedrock-agentcore-control")

    created = agentcore.create_configuration_bundle(
        bundleName=ctx.unique_name("sim2realgv"),
        components={COMPONENT: {"configuration": {"max_words": 120}}},
        commitMessage="summaries of 120 words",
        tags={"sim2real": CHECK},
    )
    bundle_id = created["bundleId"]
    ctx.on_cleanup(
        _teardown(
            lambda: agentcore.delete_configuration_bundle(bundleId=bundle_id),
            "ResourceNotFoundException",
        )
    )
    version = created["versionId"]

    on_mainline = agentcore.get_configuration_bundle(bundleId=bundle_id, branchName="mainline")
    assert on_mainline["versionId"] == version, (
        "expected branchName 'mainline' to read the bundle's only version"
    )
    words = on_mainline["components"][COMPONENT]["configuration"]["max_words"]
    assert words == 120, f"expected the mainline read to hold max_words 120, got {words!r}"

    bad_branch = _refusal(
        lambda: agentcore.get_configuration_bundle(bundleId=bundle_id, branchName="1mainline")
    )
    assert bad_branch == ("ValidationException", BRANCH_PATTERN_MESSAGE), (
        f"expected branchName '1mainline' to answer "
        f"('ValidationException', {BRANCH_PATTERN_MESSAGE!r}), got {bad_branch!r}"
    )

    exact = agentcore.get_configuration_bundle_version(bundleId=bundle_id, versionId=version)
    assert exact["versionId"] == version, "expected the version read to return the version asked for"
    assert exact["components"][COMPONENT]["configuration"]["max_words"] == 120, (
        f"expected the version read to hold max_words 120, got {exact['components']!r}"
    )

    shouted = version.upper()
    assert shouted != version, "expected the version id to contain hex letters to uppercase"
    bad_version = _refusal(
        lambda: agentcore.get_configuration_bundle_version(bundleId=bundle_id, versionId=shouted)
    )
    assert bad_version == ("ValidationException", VERSION_PATTERN_MESSAGE), (
        f"expected an uppercased versionId to answer "
        f"('ValidationException', {VERSION_PATTERN_MESSAGE!r}), got {bad_version!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
