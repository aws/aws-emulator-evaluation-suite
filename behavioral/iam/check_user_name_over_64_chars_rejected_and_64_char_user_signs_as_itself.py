"""user-name-over-64-chars-rejected-and-64-char-user-signs-as-itself."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-name-over-64-chars-rejected-and-64-char-user-signs-as-itself"
GROUP = "validation"
SERVICES = ["iam"]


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


def _declined(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; it raises itself if ``fn`` succeeds."""
    try:
        reply = fn()
    except ClientError as exc:
        e = exc.response["Error"]
        return e.get("Code", ""), e.get("Message", "")
    raise AssertionError(f"expected a refusal, got a successful reply {reply!r}")


def _signed_in(fn):
    """Call ``fn`` until IAM accepts a just-created key and its policy; ten attempts at most."""
    wait = 1.0
    failure = None
    for _ in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidClientTokenId", "AccessDenied"):
                raise
            failure = exc
        time.sleep(wait)
        wait = min(wait * 2, 16.0)
    raise AssertionError(f"the new key was never accepted within 10 attempts: {failure}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateUser refuses a 65-character name and creates nothing, while a user named with exactly
    64 characters is created and its own access key signs requests that IAM resolves to it.
    """
    iam = ctx.client("iam")
    base = ctx.unique_name("sim2real-behav-u64-")
    assert len(base) < 64, f"generated base name is {len(base)} characters"
    at_limit = base + "q" * (64 - len(base))
    over = at_limit + "w"
    assert (len(at_limit), len(over)) == (64, 65), f"{len(at_limit)}, {len(over)}"

    # Registered first so an over-long user a target wrongly creates is still removed.
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=over), "NoSuchEntity"))
    got = _declined(lambda: iam.create_user(UserName=over,
                                            Tags=[{"Key": "sim2real", "Value": CHECK}]))
    assert got == (
        "ValidationError",
        "1 validation error detected: Value at 'userName' failed to satisfy constraint: "
        "Member must have length less than or equal to 64",
    ), f"65-character CreateUser refused with {got!r}"
    # Reads take names up to 128 characters, so the refused name reads as absent, not invalid.
    absent = _declined(lambda: iam.get_user(UserName=over))
    assert absent == ("NoSuchEntity", f"The user with name {over} cannot be found."), (
        f"GetUser of the refused name answered {absent!r}"
    )

    made = iam.create_user(UserName=at_limit, Tags=[{"Key": "sim2real", "Value": CHECK}])["User"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=at_limit), "NoSuchEntity"))
    arn = made["Arn"]
    assert arn == f"arn:aws:iam::{ctx.account}:user/{at_limit}", f"CreateUser ARN {arn!r}"
    assert made["UserName"] == at_limit, f"CreateUser echoed {made['UserName']!r}"
    assert re.fullmatch(r"[\w]{16,128}", made["UserId"]), f"UserId shape {len(made['UserId'])}"

    statement = {"Effect": "Allow", "Action": "iam:GetUser", "Resource": arn}
    iam.put_user_policy(UserName=at_limit, PolicyName="read-self",
                        PolicyDocument=json.dumps({"Version": "2012-10-17",
                                                   "Statement": [statement]}))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_user_policy(UserName=at_limit, PolicyName="read-self"),
                  "NoSuchEntity")
    )
    key = iam.create_access_key(UserName=at_limit)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_access_key(UserName=at_limit, AccessKeyId=key_id),
                  "NoSuchEntity")
    )
    assert key["UserName"] == at_limit, f"CreateAccessKey answered for {key['UserName']!r}"

    signer = ctx.client(
        "iam", creds={"aws_access_key_id": key_id, "aws_secret_access_key": key["SecretAccessKey"]}
    )
    # With no UserName, GetUser answers for the principal that signed the request.
    caller = _signed_in(lambda: signer.get_user())["User"]
    assert (caller["UserName"], caller["Arn"], caller["UserId"]) == (
        at_limit, arn, made["UserId"]
    ), f"the 64-character user's key resolved to {caller['UserName']!r} / {caller['Arn']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
