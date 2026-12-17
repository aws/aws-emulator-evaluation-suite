"""rename-moves-repository-out-of-arn-scoped-grant-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rename-moves-repository-out-of-arn-scoped-grant-denied"
GROUP = "authorization"
SERVICES = ["codecommit", "iam"]

# Codes a fresh access key or grant answers with until it propagates; a just-issued key can
# also read as the repository key being unavailable.
_PROPAGATING = {
    "UnrecognizedClientException",
    "InvalidSignatureException",
    "AccessDeniedException",
    "EncryptionKeyUnavailableException",
}
_BODY = b"renamed repositories keep their history\n"


def _teardown(undo, *not_found: str):
    """Run ``undo()`` in cleanup; an error other than ``not_found`` raises."""

    def _undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return _undo


def _refused(call):
    """The ``(code, message)`` AWS refused ``call`` with; acceptance raises."""
    try:
        call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("AWS refuses this call, the target accepted it")


def _admitted(call, label: str):
    """``call()`` once IAM admits it: at most 10 attempts, backing off from 1 s."""
    pause = 1.0
    for n in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _PROPAGATING or n == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 40.0)
    raise AssertionError(f"{label}: still refused")


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Renaming a repository changes its ARN, so a user grant naming the old ARN no longer covers
    it: GetFile by the new name is refused and the old name is gone, until the grant names the new ARN.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/how-to-change-repository.html
    """
    iam = ctx.client("iam")
    cc = ctx.client("codecommit")

    old = ctx.unique_name("sim2real-xsvc-ccren-a-")
    new = ctx.unique_name("sim2real-xsvc-ccren-b-")
    created = cc.create_repository(repositoryName=old, tags={"sim2real": CHECK})["repositoryMetadata"]
    ctx.on_cleanup(_teardown(lambda: cc.delete_repository(repositoryName=old)))
    repo_id = created["repositoryId"]
    old_arn = created["Arn"]
    cc.put_file(
        repositoryName=old,
        branchName="main",
        filePath="notes.txt",
        fileContent=_BODY,
        commitMessage="first",
    )

    user = ctx.unique_name("sim2real-xsvc-ccren-u-")
    iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    access = iam.create_access_key(UserName=user)["AccessKey"]
    ctx.on_cleanup(
        _teardown(
            lambda kid=access["AccessKeyId"]: iam.delete_access_key(UserName=user, AccessKeyId=kid),
            "NoSuchEntity",
        )
    )

    def _grant(arn: str) -> None:
        iam.put_user_policy(
            UserName=user,
            PolicyName="repo-read",
            PolicyDocument=json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": ["codecommit:GetFile", "codecommit:GetRepository"],
                            "Resource": arn,
                        }
                    ],
                }
            ),
        )

    _grant(old_arn)
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_user_policy(UserName=user, PolicyName="repo-read"), "NoSuchEntity")
    )
    reader = ctx.client(
        "codecommit",
        creds={
            "aws_access_key_id": access["AccessKeyId"],
            "aws_secret_access_key": access["SecretAccessKey"],
        },
    )
    before = _admitted(
        lambda: reader.get_file(repositoryName=old, filePath="notes.txt"), "GetFile under the old name"
    )
    assert before["fileContent"] == _BODY, f"GetFile before the rename read {before['fileContent']!r}"

    cc.update_repository_name(oldName=old, newName=new)
    ctx.on_cleanup(_teardown(lambda: cc.delete_repository(repositoryName=new)))
    renamed = cc.get_repository(repositoryName=new)["repositoryMetadata"]
    new_arn = renamed["Arn"]
    assert renamed["repositoryId"] == repo_id, "the rename did not keep the repository's id"
    assert new_arn != old_arn and new_arn.endswith(f":{new}"), (
        f"the renamed repository's ARN does not end in its new name; ends {new_arn.rsplit(':', 1)[-1]!r}"
    )

    code, message = _refused(lambda: reader.get_file(repositoryName=new, filePath="notes.txt"))
    assert code == "AccessDeniedException", (
        f"GetFile by the new name answered {code!r}, expected 'AccessDeniedException'"
    )
    assert message.startswith("User: arn:") and message.endswith(
        " because no identity-based policy allows the codecommit:GetFile action"
    ), "the refusal of GetFile by the new name is not the no-identity-policy denial"
    for label, part in (
        ("the denied action", "is not authorized to perform: codecommit:GetFile on resource: "),
        ("the calling user", f":user/{user} "),
        ("the renamed repository", f"on resource: {new_arn} "),
    ):
        assert part in message, f"the refusal of GetFile by the new name does not name {label}"

    # The old ARN is still granted, so the call is authorized and answers that the name is gone.
    code, message = _refused(lambda: reader.get_repository(repositoryName=old))
    assert code == "RepositoryDoesNotExistException", (
        f"GetRepository by the old name answered {code!r}, expected 'RepositoryDoesNotExistException'"
    )
    prefix = f"{old} for "
    owner = message[len(prefix):]
    assert message.startswith(prefix) and len(owner) == 12 and owner.isdigit(), (
        "the refusal of GetRepository by the old name is not that name followed by an account id"
    )

    _grant(new_arn)
    after = _admitted(
        lambda: reader.get_file(repositoryName=new, filePath="notes.txt"),
        "GetFile once the grant names the new ARN",
    )
    assert after["fileContent"] == _BODY, (
        f"GetFile after re-granting read {after['fileContent']!r}, expected {_BODY!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
