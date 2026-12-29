"""update-user-new-path-over-512-rejected-and-user-stays-put."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-user-new-path-over-512-rejected-and-user-stays-put"
GROUP = "validation"
SERVICES = ["iam"]

PATH_MAX = 512


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of a refused call; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _path_of_length(stem, total):
    """A ``/``-delimited path of exactly ``total`` characters that starts with ``/stem/``."""
    body = f"/{stem}/"
    filler = "level/"
    while len(body) + len(filler) < total:
        body += filler
    body = body[:-1] + "q" * (total - len(body)) + "/"
    assert len(body) == total and body.endswith("/"), f"built a {len(body)}-character path"
    return body


def _listed_under(iam, prefix):
    names = []
    for page in iam.get_paginator("list_users").paginate(PathPrefix=prefix):
        names.extend(u["UserName"] for u in page["Users"])
    return names


def _until_listed(ctx, iam, prefix, want):
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60)))
    names = _listed_under(iam, prefix)
    while names != want and time.monotonic() < deadline:
        time.sleep(2)
        names = _listed_under(iam, prefix)
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateUser refuses a 513-character NewPath with a length ValidationError and leaves the
    user's path and ARN as they were; a 512-character NewPath moves the user, ARN and listing.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html
    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_UpdateUser.html
    """
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-behav-repath-")
    start_path = f"/{user}/start/"

    created = iam.create_user(
        UserName=user, Path=start_path, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["User"]
    ctx.on_cleanup(_teardown(lambda u=user: iam.delete_user(UserName=u), "NoSuchEntity"))
    start_arn = f"arn:aws:iam::{ctx.account}:user{start_path}{user}"
    assert created["Arn"] == start_arn, f"CreateUser returned ARN {created['Arn']!r}"

    too_long = _path_of_length(f"{user}-moved", PATH_MAX + 1)
    code, message = _refusal(lambda: iam.update_user(UserName=user, NewPath=too_long))
    assert code == "ValidationError", f"a {len(too_long)}-character NewPath answered {code!r}"
    expected = (
        "1 validation error detected: Value at 'newPath' failed to satisfy constraint: "
        f"Member must have length less than or equal to {PATH_MAX}"
    )
    assert message == expected, f"ValidationError message was {message!r}, expected {expected!r}"

    after_refusal = iam.get_user(UserName=user)["User"]
    assert after_refusal["Path"] == start_path, (
        f"the refused update changed the path to {len(after_refusal['Path'])} characters"
    )
    assert after_refusal["Arn"] == start_arn, (
        f"the refused update changed the ARN to {after_refusal['Arn']!r}"
    )
    assert _listed_under(iam, f"/{user}-moved/") == [], (
        "a user is listed under the path prefix the refused update named"
    )

    at_max = _path_of_length(f"{user}-moved", PATH_MAX)
    iam.update_user(UserName=user, NewPath=at_max)

    deadline = time.monotonic() + 60.0
    moved = iam.get_user(UserName=user)["User"]
    while moved["Path"] != at_max and time.monotonic() < deadline:
        time.sleep(2)
        moved = iam.get_user(UserName=user)["User"]
    assert moved["Path"] == at_max, f"after the move the path is {len(moved['Path'])} characters"
    assert moved["Arn"] == f"arn:aws:iam::{ctx.account}:user{at_max}{user}", (
        f"after the move the ARN is {moved['Arn']!r}"
    )

    listed_new = _until_listed(ctx, iam, at_max, [user])
    assert listed_new == [user], f"ListUsers under the 512-character path returned {listed_new!r}"
    listed_old = _until_listed(ctx, iam, start_path, [])
    assert listed_old == [], f"ListUsers under the original path still returns {listed_old!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
