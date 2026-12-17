"""repository-and-its-key-read-from-another-region-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "repository-and-its-key-read-from-another-region-rejected"
GROUP = "encryption"
SERVICES = ["codecommit", "kms"]

_LABEL = "cc-region-scope"


def _schedule_key_deletion(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _remove_repository(cc, name: str) -> None:
    """Delete ``name`` and wait until it no longer reads, so its key is retired after it."""
    cc.delete_repository(repositoryName=name)
    deadline = time.monotonic() + 45
    while True:
        try:
            cc.get_repository(repositoryName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "RepositoryDoesNotExistException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"repository {name!r} still reads 45 s after DeleteRepository")
        time.sleep(2)


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _listed(cc, name: str) -> bool:
    for page in cc.get_paginator("list_repositories").paginate():
        if any(r["repositoryName"] == name for r in page["repositories"]):
            return True
    return False


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A repository and its customer managed key exist only in the Region that made them: there both
    serve the repository's files, while another Region's endpoints answer
    RepositoryDoesNotExistException for the repository and NotFoundException for the key.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/regions.html
    """
    cc = ctx.client("codecommit")
    kms = ctx.client("kms")
    elsewhere = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    cc_far = ctx.client("codecommit", region=elsewhere)
    kms_far = ctx.client("kms", region=elsewhere)

    key = kms.create_key(
        Description=ctx.unique_name("sim2real-xsvc-ccregion-key-"),
        Tags=[{"TagKey": "sim2real", "TagValue": _LABEL}],
    )["KeyMetadata"]
    # Registered first, so the key is retired only after the repository is gone.
    ctx.on_cleanup(lambda k=key["KeyId"]: _schedule_key_deletion(kms, k))
    key_id, key_arn = key["KeyId"], key["Arn"]
    assert re.fullmatch(
        rf"arn:aws[\w-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key_id)}",
        key_arn,
    ), f"CreateKey returned Arn {key_arn!r}"

    name = ctx.unique_name("sim2real-xsvc-ccregion-")
    made = cc.create_repository(
        repositoryName=name, kmsKeyId=key_arn, tags={"sim2real": _LABEL}
    )["repositoryMetadata"]
    ctx.on_cleanup(lambda n=name: _remove_repository(cc, n))
    repo_arn = made["Arn"]
    assert re.fullmatch(
        rf"arn:aws[\w-]*:codecommit:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}",
        repo_arn,
    ), f"CreateRepository returned Arn {repo_arn!r}"
    assert made["kmsKeyId"] == key_arn, (
        f"CreateRepository reports kmsKeyId {made['kmsKeyId']!r}, expected the key it was given"
    )

    path = "region.txt"
    body = f"kept in {ctx.region}\n".encode()
    cc.put_file(repositoryName=name, branchName="main", filePath=path, fileContent=body,
                commitMessage="add a file")
    served = cc.get_file(repositoryName=name, commitSpecifier="main", filePath=path)
    assert served["fileContent"] == body, (
        f"GetFile in the home Region returned {served['fileContent']!r}, expected {body!r}"
    )

    missing = ("RepositoryDoesNotExistException", f"{name} for {ctx.account}")
    got = _refusal(lambda: cc_far.get_repository(repositoryName=name))
    assert got == missing, f"GetRepository in {elsewhere} answered {got!r}, expected {missing!r}"
    got = _refusal(lambda: cc_far.get_file(repositoryName=name, commitSpecifier="main",
                                           filePath=path))
    assert got == missing, f"GetFile in {elsewhere} answered {got!r}, expected {missing!r}"
    batch = cc_far.batch_get_repositories(repositoryNames=[name])
    assert (batch["repositories"], batch["repositoriesNotFound"]) == ([], [name]), (
        f"BatchGetRepositories in {elsewhere} answered found "
        f"{[r['repositoryName'] for r in batch['repositories']]!r}, "
        f"not found {batch['repositoriesNotFound']!r}"
    )
    assert not _listed(cc_far, name), f"ListRepositories in {elsewhere} lists {name!r}"

    unknown_key = ("NotFoundException", f"Invalid arn {ctx.region}")
    got = _refusal(lambda: kms_far.describe_key(KeyId=key_arn))
    assert got == unknown_key, (
        f"DescribeKey by ARN in {elsewhere} answered {got!r}, expected {unknown_key!r}"
    )
    far_arn = key_arn.replace(f":kms:{ctx.region}:", f":kms:{elsewhere}:")
    unknown_id = ("NotFoundException", f"Key '{far_arn}' does not exist")
    got = _refusal(lambda: kms_far.describe_key(KeyId=key_id))
    assert got == unknown_id, (
        f"DescribeKey by key id in {elsewhere} answered {got!r}, expected {unknown_id!r}"
    )

    # The home Region still holds both, unchanged by the reads elsewhere.
    meta = cc.get_repository(repositoryName=name)["repositoryMetadata"]
    assert (meta["Arn"], meta["kmsKeyId"]) == (repo_arn, key_arn), (
        f"GetRepository in the home Region reports {(meta['Arn'], meta['kmsKeyId'])!r}"
    )
    state = kms.describe_key(KeyId=key_arn)["KeyMetadata"]["KeyState"]
    assert state == "Enabled", f"DescribeKey in the home Region reports KeyState {state!r}"
    assert _listed(cc, name), f"ListRepositories in the home Region does not list {name!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
