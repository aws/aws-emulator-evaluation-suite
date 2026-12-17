"""repository-without-a-key-uses-the-aws-managed-codecommit-key."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags

CHECK = "repository-without-a-key-uses-the-aws-managed-codecommit-key"
GROUP = "encryption"
SERVICES = ["codecommit", "kms"]

_TAG = "repository-without-a-key-uses-the-aws-managed-codecommit-key"
_ALIAS = "alias/aws/codecommit"


def _drop_repository(cc, name: str) -> None:
    """Delete ``name`` and wait until GetRepository no longer finds it."""
    cc.delete_repository(repositoryName=name)
    deadline = time.monotonic() + 60
    while True:
        try:
            cc.get_repository(repositoryName=name)
        except cc.exceptions.RepositoryDoesNotExistException:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"repository {name!r} still readable 60 s after delete")
        time.sleep(2)


def _aliases_of(kms, key_id: str) -> set[str]:
    names: set[str] = set()
    for page in kms.get_paginator("list_aliases").paginate(KeyId=key_id):
        names.update(a["AliasName"] for a in page["Aliases"])
    return names


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A repository created without kmsKeyId is bound to the AWS managed aws/codecommit key, which
    KMS describes as an enabled symmetric ENCRYPT_DECRYPT key, and stores and returns file bytes.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/encryption.html
    """
    cc = ctx.client("codecommit")
    kms = ctx.client("kms")
    name = ctx.unique_name("repo-default-key-")

    ctx.on_cleanup(lambda: _drop_repository(cc, name))
    made = cc.create_repository(repositoryName=name, tags={"sim2real": _TAG})["repositoryMetadata"]
    bound = made["kmsKeyId"]
    pattern = rf"arn:aws[\w-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}"
    assert re.fullmatch(pattern, bound), (
        f"a repository created without kmsKeyId reports kmsKeyId {bound!r}, not a key ARN in "
        f"this account and Region"
    )

    managed = kms.describe_key(KeyId=_ALIAS)["KeyMetadata"]
    assert managed["Arn"] == bound, (
        f"{_ALIAS} resolves to a key other than the one the repository reports "
        f"(alias target ends {managed['Arn'][-12:]!r}, repository key ends {bound[-12:]!r})"
    )
    facts = (managed["KeyManager"], managed["KeyState"], managed["KeyUsage"], managed["KeySpec"])
    assert facts == ("AWS", "Enabled", "ENCRYPT_DECRYPT", "SYMMETRIC_DEFAULT"), (
        f"KMS describes the repository's key as (manager, state, usage, spec) {facts!r}"
    )
    aliases = _aliases_of(kms, managed["KeyId"])
    assert _ALIAS in aliases, f"ListAliases for the repository's key names {sorted(aliases)!r}"

    read = cc.get_repository(repositoryName=name)["repositoryMetadata"]
    assert read["kmsKeyId"] == bound, (
        "GetRepository reports a different kmsKeyId than CreateRepository returned"
    )

    payload = f"default-key content for {name}\n".encode()
    put = cc.put_file(repositoryName=name, branchName="main", filePath="readme.txt",
                      fileContent=payload, commitMessage="add readme")
    assert re.fullmatch(r"[0-9a-f]{40}", put["commitId"]), f"PutFile commitId {put['commitId']!r}"
    got = cc.get_file(repositoryName=name, commitSpecifier="main", filePath="readme.txt")
    assert got["fileContent"] == payload, (
        f"GetFile returned {got['fileContent']!r}, expected {payload!r}"
    )
    assert re.fullmatch(r"[0-9a-f]{40}", got["blobId"]), f"GetFile blobId {got['blobId']!r}"
    blob = cc.get_blob(repositoryName=name, blobId=got["blobId"])
    assert blob["content"] == payload, f"GetBlob returned {blob['content']!r}, expected {payload!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
