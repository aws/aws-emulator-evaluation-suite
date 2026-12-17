"""configuration-bundle-duplicate-name-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-bundle-duplicate-name-rejected"
GROUP = "naming"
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


def _bundles_named(cp, name: str) -> list[str]:
    ids: list[str] = []
    token = None
    while True:
        page = cp.list_configuration_bundles(**({"nextToken": token} if token else {}))
        ids += [b["bundleId"] for b in page["bundles"] if b.get("bundleName") == name]
        token = page.get("nextToken")
        if not token:
            return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second bundle under a name already taken in the account is refused with a conflict, a fresh
    name is accepted, and the original bundle and its components are left as they were.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_CreateConfigurationBundle.html
    """
    cp = ctx.client("bedrock-agentcore-control")
    taken = ctx.unique_name("sim2real")
    labels = {"sim2real": CHECK}

    first = cp.create_configuration_bundle(
        bundleName=taken,
        components={"retriever": {"configuration": {"topK": 3}}},
        commitMessage="original owner of the name",
        tags=labels,
    )
    first_id = first["bundleId"]
    ctx.on_cleanup(lambda bid=first_id: _remove_bundle(cp, bid))

    fresh = ctx.unique_name("sim2real")
    neighbour = cp.create_configuration_bundle(
        bundleName=fresh,
        components={"retriever": {"configuration": {"topK": 9}}},
        commitMessage="same shape, unused name",
        tags=labels,
    )
    neighbour_id = neighbour["bundleId"]
    ctx.on_cleanup(lambda bid=neighbour_id: _remove_bundle(cp, bid))
    assert neighbour_id != first_id, f"two names produced one bundle id: {neighbour_id!r}"

    got = _refusal(
        lambda: cp.create_configuration_bundle(
            bundleName=taken,
            components={"retriever": {"configuration": {"topK": 9}}},
            commitMessage="attempt to reuse a taken name",
            clientToken=uuid.uuid4().hex + uuid.uuid4().hex,
            tags=labels,
        )
    )
    expected = (
        "ConflictException",
        "A configuration bundle with this name already exists",
        409,
    )
    assert got == expected, f"reusing a taken bundle name answered {got!r}, expected {expected!r}"

    holders = _bundles_named(cp, taken)
    assert holders == [first_id], (
        f"ListConfigurationBundles shows {len(holders)} bundle(s) under the taken name, "
        f"expected only the original"
    )
    original = cp.get_configuration_bundle(bundleId=first_id)
    top_k = original["components"]["retriever"]["configuration"]["topK"]
    assert top_k == 3, f"the original bundle's topK became {top_k!r} after the refused create, expected 3"
    assert original["versionId"] == first["versionId"], (
        "the refused create moved the original bundle to another version"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
