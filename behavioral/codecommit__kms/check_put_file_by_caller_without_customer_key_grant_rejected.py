"""put-file-by-caller-without-customer-key-grant-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-file-by-caller-without-customer-key-grant-rejected"
GROUP = "encryption"
SERVICES = ["codecommit", "kms"]

_PATH = "src/added.txt"


def _refused(call) -> tuple:
    """(code, message) the call is refused with; success raises."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded with {result!r}")


def _settle(call, transient: tuple, label: str):
    """Run ``call`` until it stops answering a ``transient`` code; ten tries with backoff."""
    wait = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in transient or attempt == 9:
                raise AssertionError(f"{label}: {exc.response['Error']!r}") from exc
        time.sleep(wait)
        wait = min(wait * 2, 15.0)
    raise AssertionError(f"{label}: no attempt ran")


def _only_missing(undo, missing: str):
    """A teardown for ``undo`` that accepts the resource's own not-found code and raises the rest."""
    def teardown() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise
    return teardown


def _remove_repository(cc, name: str) -> None:
    """DeleteRepository, then poll GetRepository until it is gone before the key is retired."""
    _only_missing(lambda: cc.delete_repository(repositoryName=name),
                  "RepositoryDoesNotExistException")()
    for _ in range(30):
        try:
            cc.get_repository(repositoryName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "RepositoryDoesNotExistException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"{name} still readable after its delete")


def _commit_id(value: str, what: str) -> str:
    """``value`` after checking it is a 40-hex Git commit id."""
    assert re.fullmatch(r"[0-9a-f]{40}", value), f"{what} returned commit id {value!r}"
    return value


def _repo_arn(ctx, meta: dict, name: str) -> str:
    """The repository ARN from CreateRepository, checked against its Region, account and name."""
    arn = meta["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:codecommit:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}",
                        arn), f"CreateRepository for {name} returned ARN {arn!r}"
    return arn


def _head(cc, repo: str) -> str:
    return cc.get_branch(repositoryName=repo, branchName="main")["branch"]["commitId"]


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A caller allowed PutFile but not the repository's customer managed key is refused the
    commit and the branch head stays put; the AWS managed key needs no grant for the same write.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/encryption.html
    """
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    cc = ctx.client("codecommit")

    key_arn = kms.create_key(
        Description="sim2real key guarding one repository's writes",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}",
                        key_arn), f"CreateKey returned ARN {key_arn!r}"
    ctx.on_cleanup(_only_missing(
        lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7), "NotFoundException",
    ))

    guarded = ctx.unique_name("sim2real-xsvc-ccwrite-cmk-")
    ctx.on_cleanup(lambda: _remove_repository(cc, guarded))
    guarded_arn = _repo_arn(ctx, cc.create_repository(
        repositoryName=guarded, tags={"sim2real": CHECK}, kmsKeyId=key_arn)["repositoryMetadata"], guarded)
    plain = ctx.unique_name("sim2real-xsvc-ccwrite-awskey-")
    ctx.on_cleanup(lambda: _remove_repository(cc, plain))
    plain_arn = _repo_arn(ctx, cc.create_repository(
        repositoryName=plain, tags={"sim2real": CHECK})["repositoryMetadata"], plain)

    seeds = {}
    for repo in (guarded, plain):
        seeds[repo] = _commit_id(cc.put_file(repositoryName=repo, branchName="main", filePath="README",
                                             fileContent=b"first commit\n", commitMessage="seed")["commitId"],
                                 "the seed PutFile")

    writer = ctx.unique_name("sim2real-xsvc-ccwrite-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]}
    iam.create_role(RoleName=writer, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_only_missing(lambda: iam.delete_role(RoleName=writer), "NoSuchEntity"))
    commits = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["codecommit:PutFile", "codecommit:GetBranch"],
        "Resource": [guarded_arn, plain_arn],
    }]}
    iam.put_role_policy(RoleName=writer, PolicyName="commit", PolicyDocument=json.dumps(commits))
    ctx.on_cleanup(_only_missing(
        lambda: iam.delete_role_policy(RoleName=writer, PolicyName="commit"), "NoSuchEntity",
    ))
    session = _settle(
        lambda: sts.assume_role(RoleArn=f"arn:aws:iam::{ctx.account}:role/{writer}",
                                RoleSessionName="writer")["Credentials"],
        ("AccessDenied",), "assuming the writer role",
    )
    as_writer = ctx.client("codecommit", creds={
        "aws_access_key_id": session["AccessKeyId"],
        "aws_secret_access_key": session["SecretAccessKey"],
        "aws_session_token": session["SessionToken"],
    })
    content = f"written by the role into {guarded}\n".encode()

    def _commit(repo: str):
        return as_writer.put_file(repositoryName=repo, branchName="main", parentCommitId=seeds[repo],
                                  filePath=_PATH, fileContent=content, commitMessage="role write")

    plain_commit = _commit_id(_settle(lambda: _commit(plain),
                                      ("AccessDeniedException", "UnrecognizedClientException"),
                                      "PutFile into the AWS managed key repository")["commitId"],
                              "the role's PutFile into the AWS managed key repository")
    plain_head = _head(cc, plain)
    assert plain_head == plain_commit, (
        f"the AWS managed key repository's main is {plain_head!r}, not the role's commit"
    )
    plain_file = cc.get_file(repositoryName=plain, filePath=_PATH)["fileContent"]
    assert plain_file == content, f"the AWS managed key repository holds {plain_file!r}"

    got = _refused(lambda: _commit(guarded))
    want = ("EncryptionKeyAccessDeniedException",
            f"AWS CodeCommit is not authorized to access the KMS key {key_arn}")
    assert got == want, f"PutFile without the key grant answered {got!r}, expected {want!r}"
    head = _head(cc, guarded)
    assert head == seeds[guarded], (
        f"a refused PutFile moved main from the seed commit to {head!r}"
    )
    missing = _refused(lambda: cc.get_file(repositoryName=guarded, filePath=_PATH))
    assert missing == ("FileDoesNotExistException", f"Could not find path {_PATH}"), (
        f"reading the refused file answered {missing!r}"
    )

    use_key = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*",
                   "kms:DescribeKey"],
        "Resource": key_arn,
    }]}
    iam.put_role_policy(RoleName=writer, PolicyName="use-key", PolicyDocument=json.dumps(use_key))
    ctx.on_cleanup(_only_missing(
        lambda: iam.delete_role_policy(RoleName=writer, PolicyName="use-key"), "NoSuchEntity",
    ))
    landed = _commit_id(_settle(lambda: _commit(guarded), ("EncryptionKeyAccessDeniedException",),
                                "PutFile into the customer key repository after the grant")["commitId"],
                        "the granted PutFile")
    final_head = _head(cc, guarded)
    assert final_head == landed, f"main is {final_head!r}, not the commit the granted PutFile made"
    stored = cc.get_file(repositoryName=guarded, filePath=_PATH)
    assert stored["fileContent"] == content, f"the granted write stored {stored['fileContent']!r}"
    assert stored["commitId"] == landed, (
        f"the file reads from commit {stored['commitId']!r}, not the granted commit"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
