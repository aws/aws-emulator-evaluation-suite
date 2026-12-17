"""configuration-bundle-delete-reports-deleting-then-drops-every-version."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-bundle-delete-reports-deleting-then-drops-every-version"
GROUP = "lifecycle"
SERVICES = ["bedrock-agentcore-control"]

_GONE = ("ResourceNotFoundException", "Configuration bundle not found", 404)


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


def _listed_ids(cp) -> set[str]:
    ids: set[str] = set()
    token = None
    while True:
        page = cp.list_configuration_bundles(**({"nextToken": token} if token else {}))
        ids |= {b["bundleId"] for b in page["bundles"]}
        token = page.get("nextToken")
        if not token:
            return ids


def _wait_unreadable(cp, bundle_id: str, budget_s: float = 120.0) -> tuple:
    """Poll the bundle read until it is refused; the deletion finishes in the background."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            cp.get_configuration_bundle(bundleId=bundle_id)
        except ClientError as exc:
            err = exc.response["Error"]
            return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted bundle was still readable after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a two-version bundle answers 202 with status DELETING, then the bundle, each of its
    versions and its version list all read as not found and the bundle leaves the account listing.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_DeleteConfigurationBundle.html
    """
    cp = ctx.client("bedrock-agentcore-control")
    name = ctx.unique_name("sim2real")

    made = cp.create_configuration_bundle(
        bundleName=name,
        components={"router": {"configuration": {"mode": "first"}}},
        commitMessage="opening version",
        tags={"sim2real": CHECK},
    )
    bundle_id = made["bundleId"]
    ctx.on_cleanup(lambda bid=bundle_id: _remove_bundle(cp, bid))
    first_version = made["versionId"]

    second_version = cp.update_configuration_bundle(
        bundleId=bundle_id,
        components={"router": {"configuration": {"mode": "second"}}},
        parentVersionIds=[first_version],
        commitMessage="follow-up version",
    )["versionId"]
    for vid in (first_version, second_version):
        read = cp.get_configuration_bundle_version(bundleId=bundle_id, versionId=vid)
        assert read["versionId"] == vid, f"a live version read returned another version {read['versionId']!r}"

    deleted = cp.delete_configuration_bundle(bundleId=bundle_id)
    status = deleted["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 202, f"DeleteConfigurationBundle answered HTTP {status}, expected 202"
    assert deleted["status"] == "DELETING", f"delete reported status {deleted['status']!r}, expected 'DELETING'"
    assert deleted["bundleId"] == bundle_id, "the delete response named a different bundle id"
    assert deleted["bundleArn"] == made["bundleArn"], "the delete response named a different bundle ARN"

    got = _wait_unreadable(cp, bundle_id)
    assert got == _GONE, f"reading the deleted bundle answered {got!r}, expected {_GONE!r}"
    for vid in (first_version, second_version):
        got = _refusal(lambda v=vid: cp.get_configuration_bundle_version(bundleId=bundle_id, versionId=v))
        assert got == _GONE, f"a version of the deleted bundle answered {got!r}, expected {_GONE!r}"
    got = _refusal(lambda: cp.list_configuration_bundle_versions(bundleId=bundle_id))
    assert got == _GONE, f"listing the deleted bundle's versions answered {got!r}, expected {_GONE!r}"
    got = _refusal(lambda: cp.delete_configuration_bundle(bundleId=bundle_id))
    assert got == _GONE, f"deleting the bundle again answered {got!r}, expected {_GONE!r}"
    deadline = time.monotonic() + 60
    while bundle_id in _listed_ids(cp):
        assert time.monotonic() < deadline, "the deleted bundle still appears in ListConfigurationBundles after 60s"
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
