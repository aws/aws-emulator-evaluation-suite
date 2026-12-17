"""untag-drops-tag-grant-on-that-repository-only-denied."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-drops-tag-grant-on-that-repository-only-denied"
GROUP = "authorization"
SERVICES = ["codecommit", "iam"]

_TAG_KEY = "access-team"
_FILE = "shared.txt"
# Codes a fresh access key or grant answers with until it propagates; a just-issued key can
# also read as the repository key being unavailable.
_PROPAGATING = {
    "UnrecognizedClientException",
    "InvalidSignatureException",
    "AccessDeniedException",
    "EncryptionKeyUnavailableException",
}


def _teardown(undo, *not_found: str):
    """Cleanup wrapper: a delete that fails for any reason but ``not_found`` raises."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return go


def _wait_admitted(call, label: str):
    """``call()`` once IAM admits it: at most 10 attempts, backing off from 1 s."""
    pause = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _PROPAGATING or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 40.0)
    raise AssertionError(f"{label}: never admitted")


def _wait_refused(call, label: str):
    """The ``(code, message)`` ``call`` is first refused with, over at most 10 backed-off tries."""
    pause = 1.0
    for _ in range(10):
        try:
            call()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        time.sleep(pause)
        pause = min(pause * 2, 40.0)
    raise AssertionError(f"{label}: still admitted, AWS refuses it")


def _tag_value(cc, arn: str):
    return cc.list_tags_for_resource(resourceArn=arn).get("tags", {}).get(_TAG_KEY)


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """UntagResource removes only one repository's tag association: a tag-conditioned user grant
    stops admitting GetFile on that repository while the same tag still grants it on another.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/how-to-tag-repository-delete.html
    """
    iam = ctx.client("iam")
    cc = ctx.client("codecommit")
    team = f"team-{uuid.uuid4().hex[:12]}"

    repos = {}
    for label in ("kept", "untagged"):
        name = ctx.unique_name(f"sim2real-xsvc-ccabac-{label}-")
        meta = cc.create_repository(
            repositoryName=name, tags={"sim2real": CHECK, _TAG_KEY: team}
        )["repositoryMetadata"]
        ctx.on_cleanup(_teardown(lambda n=name: cc.delete_repository(repositoryName=n)))
        body = f"{label} repository\n".encode()
        cc.put_file(
            repositoryName=name, branchName="main", filePath=_FILE, fileContent=body,
            commitMessage="seed",
        )
        repos[label] = (name, meta["Arn"], body)

    user = ctx.unique_name("sim2real-xsvc-ccabac-u-")
    iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    key = iam.create_access_key(UserName=user)["AccessKey"]
    ctx.on_cleanup(
        _teardown(
            lambda kid=key["AccessKeyId"]: iam.delete_access_key(UserName=user, AccessKeyId=kid),
            "NoSuchEntity",
        )
    )
    iam.put_user_policy(
        UserName=user,
        PolicyName="by-team-tag",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "codecommit:GetFile",
                        "Resource": "*",
                        "Condition": {"StringEquals": {f"aws:ResourceTag/{_TAG_KEY}": team}},
                    }
                ],
            }
        ),
    )
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_user_policy(UserName=user, PolicyName="by-team-tag"), "NoSuchEntity")
    )
    member = ctx.client(
        "codecommit",
        creds={"aws_access_key_id": key["AccessKeyId"], "aws_secret_access_key": key["SecretAccessKey"]},
    )

    def _read(label: str):
        name = repos[label][0]
        return lambda: member.get_file(repositoryName=name, filePath=_FILE)

    for label in ("kept", "untagged"):
        _wait_admitted(_read(label), f"the tag grant admitting GetFile on {label}")

    untagged_name, untagged_arn, _ = repos["untagged"]
    kept_name, kept_arn, kept_body = repos["kept"]
    cc.untag_resource(resourceArn=untagged_arn, tagKeys=[_TAG_KEY])
    assert _tag_value(cc, untagged_arn) is None, "the untagged repository still lists the team tag"
    assert _tag_value(cc, kept_arn) == team, (
        f"the other repository's team tag reads {_tag_value(cc, kept_arn)!r}, expected it kept"
    )

    code, message = _wait_refused(_read("untagged"), "GetFile after the untag")
    assert code == "AccessDeniedException", (
        f"GetFile on the untagged repository answered {code!r}, expected 'AccessDeniedException'"
    )
    assert message.startswith("User: arn:") and message.endswith(
        " because no identity-based policy allows the codecommit:GetFile action"
    ), "the refusal of GetFile on the untagged repository is not the no-identity-policy denial"
    for label, part in (
        ("the denied action", "is not authorized to perform: codecommit:GetFile on resource: "),
        ("the calling user", f":user/{user} "),
        ("the untagged repository", f"on resource: {untagged_arn} "),
    ):
        assert part in message, f"the refusal of GetFile on the untagged repository does not name {label}"

    still = member.get_file(repositoryName=kept_name, filePath=_FILE)
    assert still["fileContent"] == kept_body, (
        f"GetFile on the still-tagged repository read {still['fileContent']!r}, expected {kept_body!r}"
    )

    cc.tag_resource(resourceArn=untagged_arn, tags={_TAG_KEY: team})
    back = _wait_admitted(_read("untagged"), "GetFile once the tag is restored")
    assert back["fileContent"] == repos["untagged"][2], (
        f"GetFile after re-tagging read {back['fileContent']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
