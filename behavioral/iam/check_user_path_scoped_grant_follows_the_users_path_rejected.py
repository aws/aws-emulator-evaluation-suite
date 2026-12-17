"""user-path-scoped-grant-follows-the-users-path-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-path-scoped-grant-follows-the-users-path-rejected"
GROUP = "path_handling"
SERVICES = ["iam"]

# A denial may end with a pointer to its authorization details, which names a per-request id.
_DETAILS_TAIL = re.compile(
    r"\. Go to \S+ for complete details, or call the GetRequestAuthorizationDetails API "
    r"with the following authorization id: \S+$"
)


def _decision(message: str) -> str:
    """The denial's own wording, without the per-request authorization-details pointer."""
    return _DETAILS_TAIL.sub("", message)


def _teardown(undo, *gone_codes: str):
    """Run ``undo()``; only the listed not-found codes count as already deleted."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _refused(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError.

    A key not yet known everywhere is retried a few times: that answer is about the key."""
    for attempt in range(8):
        try:
            out = fn()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == "InvalidClientTokenId" and attempt < 7:
                time.sleep(1.5)
                continue
            return err["Code"], _decision(err["Message"])
        raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _window(ctx, cap_s: float) -> float:
    """``cap_s`` cut to the runner's remaining time less a margin, so a wait fails on its own."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _until(ctx, probe, cap_s: float, what: str):
    """``probe()`` until it returns a truthy value, backing off from 1 s; raises naming ``what``."""
    deadline = time.monotonic() + _window(ctx, cap_s)
    pause, last = 1.0, None
    while True:
        last = probe()
        if last[0]:
            return last[1]
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not observed in time; last outcome {last[1]!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _caller(ctx, iam, name: str, statement: dict):
    """A user holding only ``statement`` inline, and an IAM client signed with its new key."""
    iam.create_user(UserName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=name), "NoSuchEntity"))
    iam.put_user_policy(
        UserName=name,
        PolicyName="path-grant",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [statement]}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_user_policy(UserName=name, PolicyName="path-grant"), "NoSuchEntity"
    ))
    key = iam.create_access_key(UserName=name)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_access_key(UserName=name, AccessKeyId=key_id), "NoSuchEntity"
    ))
    return ctx.client("iam", creds={
        "aws_access_key_id": key_id,
        "aws_secret_access_key": key["SecretAccessKey"],
    })


def _read_as(client, user: str):
    """(True, User) when the signed GetUser is allowed, else (False, (code, message))."""
    try:
        return True, client.get_user(UserName=user)["User"]
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] in ("InvalidClientTokenId", "AccessDenied"):
            return False, (err["Code"], _decision(err["Message"]))
        raise


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A grant on user/<path>/* admits GetUser on a user created under that path and refuses one
    under a sibling path; moving the user out of the path withdraws the grant, moving it back restores it.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html
    """
    iam = ctx.client("iam")
    base = ctx.unique_name("sim2real-upath-")
    granted_path = f"/{base}/"
    # Shares the granted path as a string prefix but not as a path segment.
    sibling_path = f"/{base}x/"
    inside = f"{base}-in"
    outside = f"{base}-out"
    caller_name = f"{base}-caller"
    grant = f"arn:aws:iam::{ctx.account}:user{granted_path}*"

    for user, path in ((inside, granted_path), (outside, sibling_path)):
        made = iam.create_user(
            UserName=user, Path=path, Tags=[{"Key": "sim2real", "Value": CHECK}]
        )["User"]
        ctx.on_cleanup(_teardown(lambda u=user: iam.delete_user(UserName=u), "NoSuchEntity"))
        assert made["Path"] == path, f"CreateUser stored Path {made['Path']!r}, sent {path!r}"
        want_arn = f"arn:aws:iam::{ctx.account}:user{path}{user}"
        assert made["Arn"] == want_arn, f"CreateUser ARN {made['Arn']!r}, expected {want_arn!r}"

    signed = _caller(ctx, iam, caller_name, {
        "Effect": "Allow", "Action": "iam:GetUser", "Resource": grant,
    })

    # A new key or grant can be honoured by one request and refused by the next while it
    # propagates, so the grant counts as in force only after three admitted reads in a row.
    streak = {"n": 0}

    def admitted_thrice():
        ok, out = _read_as(signed, inside)
        streak["n"] = streak["n"] + 1 if ok else 0
        return streak["n"] >= 3, out

    seen = _until(ctx, admitted_thrice, 90,
                  "the path grant admitting GetUser on the user inside the path")
    assert (seen["UserName"], seen["Path"]) == (inside, granted_path), (
        f"the signed GetUser returned {(seen['UserName'], seen['Path'])!r}"
    )

    def denial(user: str) -> str:
        return (
            f"User: arn:aws:iam::{ctx.account}:user/{caller_name} is not authorized to perform: "
            f"iam:GetUser on resource: user {user} because no identity-based policy allows the "
            "iam:GetUser action"
        )

    got = _refused(lambda: signed.get_user(UserName=outside))
    assert got == ("AccessDenied", denial(outside)), (
        f"GetUser on the user under the sibling path gave {got!r}"
    )

    iam.update_user(UserName=inside, NewPath=sibling_path)
    moved = iam.get_user(UserName=inside)["User"]
    assert moved["Path"] == sibling_path, f"after UpdateUser NewPath, GetUser Path is {moved['Path']!r}"

    def refused_now():
        ok, out = _read_as(signed, inside)
        return (not ok and out[0] == "AccessDenied"), out

    got = _until(ctx, refused_now, 90, "GetUser refused once the user left the granted path")
    assert got == ("AccessDenied", denial(inside)), (
        f"GetUser on the user moved out of the path gave {got!r}"
    )

    iam.update_user(UserName=inside, NewPath=granted_path)
    back = _until(ctx, lambda: _read_as(signed, inside), 90,
                  "GetUser admitted again once the user returned to the granted path")
    assert back["Path"] == granted_path, f"the restored user reads Path {back['Path']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
