"""scoped-credentials-ignore-session-tags-sent-with-the-request."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scoped-credentials-ignore-session-tags-sent-with-the-request"
GROUP = "credential-issuance"
SERVICES = ["sts"]

_POLICY_NAME = "tag-conditioned-reads"
_TAG_KEY = "project"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


# IAM may append a pointer to the request's authorization details, carrying a per-request id.
_POINTER = re.compile(
    r"\. Go to https://\S+/authorization-details/(?P<id>[0-9a-z]+) for complete details, or call "
    r"the GetRequestAuthorizationDetails API with the following authorization id: (?P=id)$"
)


def _denial(call) -> tuple[str, str]:
    """(code, message) of the refusal ``call`` raises, the message without the authorization
    pointer; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], _POINTER.sub("", err.get("Message", ""))
    raise AssertionError(f"the request was served instead of refused: {answer!r}")


def _once_visible(ctx, call, code: str = "AccessDenied", attempts: int = 9):
    """``call()``, repeated with backoff while a just-written IAM grant still answers ``code``."""
    pause = 1.0
    for n in range(attempts):
        try:
            return call()
        except ClientError as exc:
            left = ctx.time_left()
            left = 600.0 if left is None else left
            if exc.response["Error"]["Code"] != code or n == attempts - 1 or left < pause + 45:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


def _keys(creds: dict) -> dict:
    return {
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    }


def _scope_with_extra_tag(ctx, creds: dict, value: str, policy: str) -> dict:
    """GetScopedCredentials from ``creds`` with a session tag ``_TAG_KEY=value`` added to the request."""
    caller = ctx.client("sts", creds=_keys(creds))

    def _add(params, **_kwargs):
        params["body"]["Tags.member.1.Key"] = _TAG_KEY
        params["body"]["Tags.member.1.Value"] = value

    caller.meta.events.register("before-call.sts.GetScopedCredentials", _add)
    return _once_visible(ctx, lambda: caller.get_scoped_credentials(Policy=policy))


def _not_authorized(session_arn: str, role: str) -> str:
    return (
        f"User: {session_arn} is not authorized to perform: iam:ListRoleTags on resource: "
        f"role {role} because no identity-based policy allows the iam:ListRoleTags action"
    )


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """GetScopedCredentials cannot add or modify session tags: a tag sent with the request is not
    applied, and the scoped session keeps the tags set at AssumeRole, or none."""
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    role = ctx.unique_name("sim2real-behav-scoped-tags-")
    kept = ctx.unique_name("kept-")
    offered = ctx.unique_name("offered-")

    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
        }],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role: iam.delete_role(RoleName=n), "NoSuchEntity"))

    # GetRole answers only a session tagged with the value AssumeRole set; ListRoleTags only
    # one tagged with the value offered to GetScopedCredentials.
    tag_ref = f"aws:PrincipalTag/{_TAG_KEY}"
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "sts:GetScopedCredentials", "Resource": "*"},
            {"Effect": "Allow", "Action": "iam:GetRole", "Resource": role_arn,
             "Condition": {"StringEquals": {tag_ref: kept}}},
            {"Effect": "Allow", "Action": "iam:ListRoleTags", "Resource": role_arn,
             "Condition": {"StringEquals": {tag_ref: offered}}},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY_NAME, PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(
        lambda n=role: iam.delete_role_policy(RoleName=n, PolicyName=_POLICY_NAME), "NoSuchEntity"
    ))

    scope = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["iam:GetRole", "iam:ListRoleTags"],
                       "Resource": role_arn}],
    })

    # A session tagged at AssumeRole: the offered value does not replace the tag.
    tagged_name = ctx.unique_name("sim2real-tagged-")
    tagged = _once_visible(ctx, lambda: sts.assume_role(
        RoleArn=role_arn, RoleSessionName=tagged_name, Tags=[{"Key": _TAG_KEY, "Value": kept}],
    ))
    scoped = _scope_with_extra_tag(ctx, tagged["Credentials"], offered, scope)
    scoped_iam = ctx.client("iam", creds=_keys(scoped["Credentials"]))
    # The positive control: the tag set at AssumeRole still satisfies its condition.
    got = _once_visible(ctx, lambda: scoped_iam.get_role(RoleName=role))["Role"]
    assert got["Arn"] == role_arn, f"GetRole through the scoped session read {got['Arn']!r}"
    tagged_arn = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{tagged_name}"
    code, message = _denial(lambda: scoped_iam.list_role_tags(RoleName=role))
    assert (code, message) == ("AccessDenied", _not_authorized(tagged_arn, role)), (
        f"ListRoleTags, granted only to the offered tag value, answered {code!r}: {message!r}"
    )

    # A session with no tags: the offered tag is not added either.
    plain_name = ctx.unique_name("sim2real-untagged-")
    plain = _once_visible(ctx, lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=plain_name))
    unmarked = _scope_with_extra_tag(ctx, plain["Credentials"], offered, scope)
    unmarked_iam = ctx.client("iam", creds=_keys(unmarked["Credentials"]))
    plain_arn = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{plain_name}"
    code, message = _denial(lambda: unmarked_iam.list_role_tags(RoleName=role))
    assert (code, message) == ("AccessDenied", _not_authorized(plain_arn, role)), (
        f"ListRoleTags from an untagged session answered {code!r}: {message!r}"
    )
    code, message = _denial(lambda: unmarked_iam.get_role(RoleName=role))
    expected = _not_authorized(plain_arn, role).replace("ListRoleTags", "GetRole")
    assert (code, message) == ("AccessDenied", expected), (
        f"GetRole from an untagged session answered {code!r}: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
