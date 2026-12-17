"""domain-given-a-key-alias-is-active-on-the-aliased-key."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "domain-given-a-key-alias-is-active-on-the-aliased-key"
GROUP = "encryption"
SERVICES = ["codeartifact", "kms"]


def _gone_on(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and treats only the listed not-found codes as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _schedule_key_removal(kms, key_id: str) -> None:
    """Put the key on the 7-day deletion schedule; an existing schedule counts only once read back."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] == "PendingDeletion":
                return
        raise


def _drop_domain(ca, name: str) -> None:
    """Delete the domain and read until DescribeDomain no longer finds it."""
    try:
        ca.delete_domain(domain=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 40
    while True:
        try:
            ca.describe_domain(domain=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"domain {name!r} still described 40s after its delete")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "plane:data",
      "dp:api")
def run(ctx) -> None:
    """CreateDomain given a KMS alias returns an Active domain whose encryptionKey is the aliased
    key's ARN, and assets published under that key read back intact.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/domain-create.html
    """
    kms = ctx.client("kms")
    ca = ctx.client("codeartifact")

    key = kms.create_key(Description=f"sim2real-{CHECK}",
                         Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]
    ctx.on_cleanup(lambda k=key["KeyId"]: _schedule_key_removal(kms, k))
    alias = f"alias/{ctx.unique_name('sim2real-xsvc-')}"
    kms.create_alias(AliasName=alias, TargetKeyId=key["KeyId"])
    ctx.on_cleanup(_gone_on(lambda: kms.delete_alias(AliasName=alias), "NotFoundException"))

    domain = ctx.unique_name("sim2real-xsvc-")
    made = ca.create_domain(domain=domain, encryptionKey=alias,
                            tags=[{"key": "sim2real", "value": CHECK}])["domain"]
    ctx.on_cleanup(lambda d=domain: _drop_domain(ca, d))
    assert made["status"] == "Active", f"CreateDomain returned status {made['status']!r}"
    assert made["encryptionKey"] == key["Arn"], (
        f"CreateDomain given {alias!r} reports encryptionKey {made['encryptionKey']!r}, "
        f"expected the aliased key's ARN {key['Arn']!r}"
    )

    read = ca.describe_domain(domain=domain)["domain"]
    shape = (read["status"], read["encryptionKey"], read["repositoryCount"], read["assetSizeBytes"])
    assert shape == ("Active", key["Arn"], 0, 0), (
        f"DescribeDomain reads (status, key, repositories, bytes) as {shape!r}"
    )

    repo = ctx.unique_name("sim2real-xsvc-repo-")
    ca.create_repository(domain=domain, repository=repo,
                         tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_gone_on(lambda: ca.delete_repository(domain=domain, repository=repo),
                            "ResourceNotFoundException"))

    content = f"{domain} holds this under its own key\n".encode()
    sha = hashlib.sha256(content).hexdigest()
    ca.publish_package_version(
        domain=domain, repository=repo, format="generic", namespace="keyed", package="note",
        packageVersion="2.1.0", assetContent=content, assetName="note.txt", assetSHA256=sha,
    )
    assets = ca.list_package_version_assets(
        domain=domain, repository=repo, format="generic", namespace="keyed", package="note",
        packageVersion="2.1.0",
    )["assets"]
    listed = {(a["name"], a["size"], a["hashes"].get("SHA-256")) for a in assets}
    assert listed == {("note.txt", len(content), sha)}, f"the version lists assets {listed!r}"
    back = ca.get_package_version_asset(
        domain=domain, repository=repo, format="generic", namespace="keyed", package="note",
        packageVersion="2.1.0", asset="note.txt",
    )["asset"].read()
    assert back == content, f"the asset read back as {back!r}, expected {content!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
