"""identity-policy-denying-kms-blocks-aws-managed-key-repository-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

_SETTLING = ("AccessDeniedException", "UnrecognizedClientException")
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"

CHECK = "identity-policy-denying-kms-blocks-aws-managed-key-repository-denied"
GROUP = "encryption"
SERVICES = ["codecommit", "kms"]

_FILE = "docs/index.md"


def _refusal(call) -> tuple:
    """Code and message of the refusal; the call succeeding fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was not refused: {reply!r}")


def _bounded(call, codes: tuple, label: str):
    """``call`` repeated with backoff while it answers one of ``codes`` (IAM settling), ten times."""
    nap = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 9:
                raise AssertionError(f"{label}: {exc.response['Error']!r}") from exc
        time.sleep(nap)
        nap = min(nap * 2, 15.0)
    raise AssertionError(f"{label}: no attempt")


def _unless_missing(missing: str, undo):
    def teardown() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise
    return teardown


def _session_client(ctx, sts, role: str, session: str):
    c = _bounded(
        lambda: sts.assume_role(RoleArn=f"arn:aws:iam::{ctx.account}:role/{role}",
                                RoleSessionName=session)["Credentials"],
        ("AccessDenied",), f"assuming {session}",
    )
    return ctx.client("codecommit", creds={
        "aws_access_key_id": c["AccessKeyId"],
        "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"],
    })


def _policy(ctx, prefix: str, deny_kms: bool) -> str:
    statements = [{
        "Effect": "Allow",
        "Action": ["codecommit:CreateRepository", "codecommit:GetFile", "codecommit:GetRepository"],
        "Resource": f"arn:aws:codecommit:{ctx.region}:{ctx.account}:{prefix}*",
    }]
    if deny_kms:
        statements.append({"Effect": "Deny", "Action": "kms:*", "Resource": "*"})
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A caller whose own policy denies KMS cannot read or create a repository under the AWS
    managed aws/codecommit key, which needs no grant otherwise; dropping the deny restores both.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/encryption.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    kms = ctx.client("kms")
    cc = ctx.client("codecommit")

    prefix = ctx.unique_name("sim2real-xsvc-ccdeny-")
    repo = f"{prefix}-seeded"
    ctx.on_cleanup(_unless_missing(
        "RepositoryDoesNotExistException", lambda: cc.delete_repository(repositoryName=repo),
    ))
    meta = cc.create_repository(repositoryName=repo, tags={"sim2real": CHECK})["repositoryMetadata"]
    key_arn_shape = rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{_UUID}"
    assert re.fullmatch(key_arn_shape, meta["kmsKeyId"]), (
        f"a repository created without a key reports kmsKeyId {meta['kmsKeyId']!r}, not a key ARN"
    )
    assert re.fullmatch(_UUID, meta["repositoryId"]), f"repositoryId {meta['repositoryId']!r} is not a UUID"
    managed = kms.describe_key(KeyId=meta["kmsKeyId"])["KeyMetadata"]
    assert managed["Arn"] == meta["kmsKeyId"], (
        f"DescribeKey names ARN {managed['Arn']!r}, the repository reports {meta['kmsKeyId']!r}"
    )
    assert managed["KeyManager"] == "AWS", (
        f"a repository created without a key is under a {managed['KeyManager']!r} managed key"
    )
    text = f"index of {repo}\n".encode()
    cc.put_file(repositoryName=repo, branchName="main", filePath=_FILE, fileContent=text,
                commitMessage="seed")

    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]})
    roles = {}
    for label, deny in (("open", False), ("denied", True)):
        name = f"{prefix}-{label}"
        iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                        Tags=[{"Key": "sim2real", "Value": CHECK}])
        ctx.on_cleanup(_unless_missing("NoSuchEntity", lambda n=name: iam.delete_role(RoleName=n)))
        iam.put_role_policy(RoleName=name, PolicyName="repos", PolicyDocument=_policy(ctx, prefix, deny))
        ctx.on_cleanup(_unless_missing(
            "NoSuchEntity", lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="repos"),
        ))
        roles[label] = _session_client(ctx, sts, name, label)

    control = _bounded(lambda: roles["open"].get_file(repositoryName=repo, filePath=_FILE),
                       _SETTLING, "GetFile by the caller with no KMS statement")
    assert control["fileContent"] == text, f"the open caller read {control['fileContent']!r}"

    def _read():
        return roles["denied"].get_file(repositoryName=repo, filePath=_FILE)

    def _read_refusal() -> tuple:
        """The denied caller's GetFile refusal; a settling code re-raises, a served read fails."""
        try:
            served = _read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in _SETTLING:
                raise
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
        raise AssertionError(f"GetFile under a KMS deny was served {served['fileSize']} bytes")

    # The allow and the deny sit in one policy document, so once CodeCommit stops answering a
    # settling code the deny is live as well and a served read is a failure, never retried.
    read_got = _bounded(_read_refusal, _SETTLING, "GetFile under the KMS deny")
    want_read = ("EncryptionKeyAccessDeniedException",
                 f"AWS CodeCommit is not authorized to access the KMS key {managed['Arn']}")
    assert read_got == want_read, f"GetFile under a KMS deny answered {read_got!r}, expected {want_read!r}"

    fresh = f"{prefix}-fresh"
    ctx.on_cleanup(_unless_missing(
        "RepositoryDoesNotExistException", lambda: cc.delete_repository(repositoryName=fresh),
    ))
    create_got = _refusal(lambda: roles["denied"].create_repository(repositoryName=fresh))
    want_create = ("EncryptionKeyAccessDeniedException",
                   "AWS CodeCommit is not authorized to access the KMS key alias/aws/codecommit")
    assert create_got == want_create, (
        f"CreateRepository under a KMS deny answered {create_got!r}, expected {want_create!r}"
    )
    absent = _refusal(lambda: cc.get_repository(repositoryName=fresh))
    want_absent = ("RepositoryDoesNotExistException", f"{fresh} for {ctx.account}")
    assert absent == want_absent, f"the refused repository reads as {absent!r}, expected {want_absent!r}"

    iam.put_role_policy(RoleName=f"{prefix}-denied", PolicyName="repos",
                        PolicyDocument=_policy(ctx, prefix, False))
    restored = _bounded(_read, ("EncryptionKeyAccessDeniedException",), "GetFile after the deny is lifted")
    assert restored["fileContent"] == text, f"after lifting the deny GetFile read {restored['fileContent']!r}"
    made = _bounded(lambda: roles["denied"].create_repository(repositoryName=fresh),
                    ("EncryptionKeyAccessDeniedException",), "CreateRepository after the deny is lifted")
    made_meta = made["repositoryMetadata"]
    assert re.fullmatch(_UUID, made_meta["repositoryId"]), (
        f"the new repositoryId {made_meta['repositoryId']!r} is not a UUID"
    )
    assert made_meta["kmsKeyId"] == meta["kmsKeyId"], (
        f"the new repository is under {made_meta['kmsKeyId']!r}, not the AWS managed key"
    )
    listed = cc.get_repository(repositoryName=fresh)["repositoryMetadata"]
    assert listed["repositoryId"] == made_meta["repositoryId"], (
        f"GetRepository returns id {listed['repositoryId']!r}, the create returned {made_meta['repositoryId']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
