"""configuration-bundle-version-of-another-bundle-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-bundle-version-of-another-bundle-rejected"
GROUP = "versioning"
SERVICES = ["bedrock-agentcore-control"]


def _refusal(call):
    """(code, message, http status) of the error ``call`` raises; acceptance raises instead."""
    try:
        accepted = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the request was accepted when a refusal was expected: {accepted!r}")


def _remove_bundle(cp, bundle_id: str) -> None:
    """Delete one bundle; only its not-found answer means there is nothing left to delete."""
    try:
        cp.delete_configuration_bundle(bundleId=bundle_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A version read is scoped to the bundle in its path: a live bundle refuses with 404 both a
    version id it never minted and a real version id that belongs to another bundle.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_GetConfigurationBundleVersion.html
    """
    cp = ctx.client("bedrock-agentcore-control")
    owned = {}
    for label, depth in (("alpha", 1), ("beta", 2)):
        made = cp.create_configuration_bundle(
            bundleName=ctx.unique_name("sim2real"),
            components={"ranker": {"configuration": {"depth": depth}}},
            commitMessage=f"{label} first version",
            tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(lambda bid=made["bundleId"]: _remove_bundle(cp, bid))
        owned[label] = made

    alpha_id, alpha_v = owned["alpha"]["bundleId"], owned["alpha"]["versionId"]
    beta_id, beta_v = owned["beta"]["bundleId"], owned["beta"]["versionId"]

    for bid, vid, depth in ((alpha_id, alpha_v, 1), (beta_id, beta_v, 2)):
        read = cp.get_configuration_bundle_version(bundleId=bid, versionId=vid)
        assert read["bundleId"] == bid and read["versionId"] == vid, (
            "a version read under its own bundle returned another bundle or version"
        )
        got_depth = read["components"]["ranker"]["configuration"]["depth"]
        assert got_depth == depth, f"a version read returned depth {got_depth!r}, expected {depth}"

    expected = ("ResourceNotFoundException", "Configuration bundle version not found", 404)
    crossed = _refusal(lambda: cp.get_configuration_bundle_version(bundleId=alpha_id, versionId=beta_v))
    assert crossed == expected, (
        f"reading another bundle's version under this bundle answered {crossed!r}, expected {expected!r}"
    )
    never = str(uuid.uuid4())
    unknown = _refusal(lambda: cp.get_configuration_bundle_version(bundleId=alpha_id, versionId=never))
    assert unknown == expected, (
        f"reading a version id the bundle never minted answered {unknown!r}, expected {expected!r}"
    )

    listed = {v["versionId"] for v in cp.list_configuration_bundle_versions(bundleId=alpha_id)["versions"]}
    assert beta_v not in listed and alpha_v in listed, (
        f"the bundle's version list holds {len(listed)} id(s); its own version present: "
        f"{alpha_v in listed}, the other bundle's present: {beta_v in listed}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
