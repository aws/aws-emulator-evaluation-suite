"""principal-tag-condition-matches-a-256-character-non-ascii-user-tag."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "principal-tag-condition-matches-a-256-character-non-ascii-user-tag"
GROUP = "authorization"
SERVICES = ["iam"]

# 256 characters, 512 bytes in UTF-8: the limit counts characters.
_TEAM = "ü" * 128 + "ñ" * 128
# The same length and byte count, differing only in the 256th character.
_OTHER_TEAM = _TEAM[:-1] + "ö"
# A new access key and a new inline policy reach IAM authorization only after propagation.
_SETTLING = frozenset({"AccessDenied", "InvalidClientTokenId"})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _once_settled(fn, what: str):
    """``fn()`` after the new identity settles; at most ten tries with exponential backoff."""
    pause = 1.0
    error = None
    for _ in range(10):
        try:
            return fn()
        except ClientError as exc:
            error = exc.response["Error"]
        if error["Code"] not in _SETTLING:
            break
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError(f"{what} was refused: {error!r}")


def _once_refused(fn, what: str) -> dict:
    """The error ``fn()`` raises once a retag reaches authorization; ten tries with backoff.

    A success meanwhile is the old tag still in effect; ``InvalidClientTokenId`` is a front end
    that has not yet seen the key.
    """
    pause = 1.0
    for _ in range(10):
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidClientTokenId":
                return exc.response["Error"]
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError(f"{what} was still allowed after ten tries")


def _expected_denial(head: str, message: str) -> str:
    """``head`` and the denial's authorization-details pointer, whose console link and id vary
    per request: both are taken from ``message`` and the link must end in that same id."""
    found = re.search(r"Go to (https://\S+#/authorization-details/)(\S+) for complete", message)
    link, authz = (found.group(1), found.group(2)) if found else ("<link>/", "<id>")
    return (f"{head}. Go to {link}{authz} for complete details, or call the "
            f"GetRequestAuthorizationDetails API with the following authorization id: {authz}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A 256-character tag value of two-byte characters is accepted on a user and an
    aws:PrincipalTag condition naming that exact value authorizes the user's own calls; retagged
    with a value differing only in its last character, the same user is denied.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html
    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access_iam-tags.html
    """
    iam = ctx.client("iam")
    base = ctx.unique_name("sim2real-behav-ptag-")
    user = f"{base}-member"
    target = f"{base}-target"
    assert len(_TEAM) == 256 and len(_TEAM.encode("utf-8")) == 512

    iam.create_user(UserName=user, Tags=[{"Key": "team", "Value": _TEAM},
                                         {"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    stored = {t["Key"]: t["Value"] for t in iam.list_user_tags(UserName=user)["Tags"]}
    assert stored.get("team") == _TEAM, (
        f"ListUserTags returned {len(stored.get('team') or '')} characters under 'team', "
        f"expected the 256-character value the user was created with"
    )

    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "iam:ListRoleTags",
            "Resource": f"arn:aws:iam::{ctx.account}:role/{base}-*",
            "Condition": {"StringEquals": {"aws:PrincipalTag/team": _TEAM}},
        }],
    }
    iam.put_user_policy(UserName=user, PolicyName="team-gated", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_user_policy(UserName=user, PolicyName="team-gated"), "NoSuchEntity"))

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=target, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "marker", "Value": base}, {"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=target), "NoSuchEntity"))

    key = iam.create_access_key(UserName=user)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_access_key(UserName=user, AccessKeyId=key_id), "NoSuchEntity"))
    member = ctx.client("iam", creds={"aws_access_key_id": key_id,
                                      "aws_secret_access_key": key["SecretAccessKey"]})

    listed = _once_settled(lambda: member.list_role_tags(RoleName=target),
                           "ListRoleTags as the tagged user")
    marker = {t["Key"]: t["Value"] for t in listed["Tags"]}.get("marker")
    assert marker == base, (
        f"the tagged user read marker {marker!r} on its target role, expected {base!r}"
    )

    iam.tag_user(UserName=user, Tags=[{"Key": "team", "Value": _OTHER_TEAM}])
    retagged = {t["Key"]: t["Value"] for t in iam.list_user_tags(UserName=user)["Tags"]}.get("team")
    assert retagged == _OTHER_TEAM, (
        f"after TagUser the 'team' tag holds {len(retagged or '')} characters ending "
        f"{(retagged or '')[-1:]!r}, expected 256 ending 'ö'"
    )

    error = _once_refused(lambda: member.list_role_tags(RoleName=target),
                          "ListRoleTags as the retagged user")
    head = (
        f"User: arn:aws:iam::{ctx.account}:user/{user} is not authorized to perform: "
        f"iam:ListRoleTags on resource: role {target} because no identity-based policy allows "
        "the iam:ListRoleTags action"
    )
    got = (error["Code"], error["Message"])
    expected = ("AccessDenied", _expected_denial(head, error["Message"]))
    assert got == expected, (
        f"ListRoleTags after the last character of the tag changed gave {got!r}, "
        f"expected {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
