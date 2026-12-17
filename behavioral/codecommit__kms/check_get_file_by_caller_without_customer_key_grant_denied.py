"""get-file-by-caller-without-customer-key-grant-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-file-by-caller-without-customer-key-grant-denied"
GROUP = "encryption"
SERVICES = ["codecommit", "kms"]

#: The KMS actions the guide says a caller needs allowed on a customer managed repository key.
_KEY_ACTIONS = [
    "kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:DescribeKey",
]


def _refusal(call) -> tuple:
    """(code, message) of the refused call; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _retry_on(codes: tuple, call, what: str):
    """``call()`` retried while it answers one of ``codes``, as an IAM change takes effect."""
    pause = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 9:
                raise AssertionError(f"{what} kept failing: {exc.response['Error']!r}") from exc
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    raise AssertionError(f"{what} never ran")


def _drop_repository(cc, name: str) -> None:
    """Delete one repository and wait until it reads as absent, so its key outlives it."""
    try:
        cc.delete_repository(repositoryName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryDoesNotExistException":
            raise
    for _ in range(30):
        try:
            cc.get_repository(repositoryName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "RepositoryDoesNotExistException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"repository {name} still answers after DeleteRepository")


def _retire_key(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _delete_quietly(call, missing: str):
    def undo() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise
    return undo


def _reader_role(ctx, iam, name: str, repo_arns: list) -> None:
    """A role this account may assume, allowed to read the given repositories and nothing in KMS."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_delete_quietly(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    reads = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["codecommit:GetFile", "codecommit:GetRepository"],
            "Resource": repo_arns,
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="repository-reads", PolicyDocument=json.dumps(reads))
    ctx.on_cleanup(_delete_quietly(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="repository-reads"),
        "NoSuchEntity",
    ))


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A caller allowed GetFile but nothing in KMS reads a file from a repository under the AWS
    managed key, yet is refused it under a customer managed key until its policy allows the key.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/encryption.html
    """
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    cc = ctx.client("codecommit")

    key_arn = kms.create_key(
        Description="sim2real customer key for one repository read",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}",
                        key_arn), f"CreateKey returned ARN {key_arn!r}"
    ctx.on_cleanup(lambda: _retire_key(kms, key_arn))

    keyed = ctx.unique_name("sim2real-xsvc-ccread-cmk-")
    ctx.on_cleanup(lambda: _drop_repository(cc, keyed))
    keyed_meta = cc.create_repository(repositoryName=keyed, tags={"sim2real": CHECK}, kmsKeyId=key_arn)["repositoryMetadata"]
    assert keyed_meta.get("kmsKeyId") == key_arn, (
        f"the repository reports key {keyed_meta.get('kmsKeyId')!r}, expected the key it was given"
    )
    managed = ctx.unique_name("sim2real-xsvc-ccread-awskey-")
    ctx.on_cleanup(lambda: _drop_repository(cc, managed))
    managed_meta = cc.create_repository(repositoryName=managed, tags={"sim2real": CHECK})["repositoryMetadata"]

    body = f"bytes stored for {keyed}\n".encode()
    for repo in (keyed, managed):
        cc.put_file(repositoryName=repo, branchName="main", filePath="notes/read-me.txt",
                    fileContent=body, commitMessage="seed one file")

    role = ctx.unique_name("sim2real-xsvc-ccread-")
    _reader_role(ctx, iam, role, [keyed_meta["Arn"], managed_meta["Arn"]])
    creds = _retry_on(
        ("AccessDenied",),
        lambda: sts.assume_role(RoleArn=f"arn:aws:iam::{ctx.account}:role/{role}",
                                RoleSessionName="reader")["Credentials"],
        "AssumeRole on the new reader role",
    )
    reader = ctx.client("codecommit", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    control = _retry_on(
        ("AccessDeniedException", "UnrecognizedClientException"),
        lambda: reader.get_file(repositoryName=managed, filePath="notes/read-me.txt"),
        "GetFile on the AWS managed key repository",
    )
    assert control["fileContent"] == body, (
        f"the AWS managed key repository returned {control['fileContent']!r}, expected {body!r}"
    )

    got = _refusal(lambda: reader.get_file(repositoryName=keyed, filePath="notes/read-me.txt"))
    want = ("EncryptionKeyAccessDeniedException",
            f"AWS CodeCommit is not authorized to access the KMS key {key_arn}")
    assert got == want, f"GetFile without a grant on the customer key answered {got!r}, expected {want!r}"

    owner_read = cc.get_file(repositoryName=keyed, filePath="notes/read-me.txt")
    assert owner_read["fileContent"] == body, (
        f"the key's account principal read {owner_read['fileContent']!r}, expected {body!r}"
    )

    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": _KEY_ACTIONS, "Resource": key_arn}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="key-use", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_delete_quietly(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="key-use"), "NoSuchEntity",
    ))

    granted = _retry_on(
        ("EncryptionKeyAccessDeniedException",),
        lambda: reader.get_file(repositoryName=keyed, filePath="notes/read-me.txt"),
        "GetFile on the customer key repository after the key grant",
    )
    assert granted["fileContent"] == body, (
        f"after the key grant GetFile returned {granted['fileContent']!r}, expected {body!r}"
    )
    assert granted["commitId"] == owner_read["commitId"], (
        f"the granted read came from commit {granted['commitId']!r}, the owner's from "
        f"{owner_read['commitId']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
