"""start-session-on-deleted-application-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "start-session-on-deleted-application-rejected"
GROUP = "session-validation"
SERVICES = ["emr-serverless"]

_SESSION_ENDED = ("TERMINATED", "FAILED")


def _refusal_of(fn):
    """What ``fn`` is refused with, as (code, message); an accepted call is a failure of its own."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, but the call returned {answer!r}")


def _await(ctx, read, done, cap_s, what):
    """Poll ``read`` every two seconds until ``done``; the cap shrinks to fit the time left."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    budget = max(5.0, min(cap_s, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"waited {budget:.0f}s for {what}; last read {seen!r}")
        time.sleep(2)


def _app(emrs, app_id):
    return emrs.get_application(applicationId=app_id)["application"]["state"]


def _session(emrs, app_id, session_id):
    return emrs.get_session(applicationId=app_id, sessionId=session_id)["session"]["state"]


def _retire_app(ctx, emrs, app_id):
    """Bring the application to TERMINATED: stop it when running, then delete it."""
    state = _await(ctx, lambda: _app(emrs, app_id),
                   lambda s: s not in ("CREATING", "STARTING", "STOPPING"), 600, "a settled application")
    if state == "TERMINATED":
        return
    if state == "STARTED":
        emrs.stop_application(applicationId=app_id)
        _await(ctx, lambda: _app(emrs, app_id), lambda s: s == "STOPPED", 600, "a stopped application")
    try:
        emrs.delete_application(applicationId=app_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _await(ctx, lambda: _app(emrs, app_id), lambda s: s == "TERMINATED", 300, "a terminated application")


def _close_session(ctx, emrs, app_id, session_id):
    """Terminate the session unless it has ended or is gone, and wait for an ended state."""
    try:
        state = _session(emrs, app_id, session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if state not in _SESSION_ENDED:
        emrs.terminate_session(applicationId=app_id, sessionId=session_id)
    _await(ctx, lambda: _session(emrs, app_id, session_id), lambda s: s in _SESSION_ENDED,
           600, "the session ending")


def _remove_role(iam, role_name):
    try:
        iam.delete_role(RoleName=role_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _open(emrs, request):
    """StartSession, retried a bounded number of times while the new role cannot be assumed yet."""
    for attempt in range(8):
        try:
            return emrs.start_session(**request)
        except ClientError as exc:
            if attempt == 7 or "Could not assume runtime role" not in exc.response["Error"].get("Message", ""):
                raise
        time.sleep(2 ** min(attempt, 3))
    raise AssertionError("unreachable")


def _session_ids(emrs, app_id):
    pages = emrs.get_paginator("list_sessions").paginate(applicationId=app_id)
    return sorted(s["sessionId"] for page in pages for s in page["sessions"])


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A deleted interactive application reads TERMINATED, and StartSession on it is refused with
    ValidationException naming that state; only the session opened while it was live is listed.

    Reference: https://docs.aws.amazon.com/emr-serverless/latest/APIReference/API_StartSession.html
    """
    iam = ctx.client("iam")
    emrs = ctx.client("emr-serverless")

    role_name = ctx.unique_name("sim2real-emrs-gone-")
    ctx.on_cleanup(lambda: _remove_role(iam, role_name))
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Principal": {"Service": "emr-serverless.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    app_id = emrs.create_application(
        name=ctx.unique_name("sim2real-emrs-gone-"),
        releaseLabel="emr-7.13.0",
        type="SPARK",
        clientToken=ctx.unique_name("app-"),
        interactiveConfiguration={"sessionEnabled": True},
        tags={"sim2real": CHECK},
    )["applicationId"]
    ctx.on_cleanup(lambda: _retire_app(ctx, emrs, app_id))
    assert re.fullmatch(r"[0-9a-z]{16,64}", app_id), f"CreateApplication answered application id {app_id!r}"
    _await(ctx, lambda: _app(emrs, app_id), lambda s: s == "CREATED", 300, "a CREATED application")

    opened = _open(emrs, {"applicationId": app_id, "clientToken": ctx.unique_name("sess-"),
                          "executionRoleArn": role_arn})
    live_session = opened["sessionId"]
    assert re.fullmatch(r"[0-9a-z]{16,64}", live_session), f"StartSession answered session id {live_session!r}"
    ctx.on_cleanup(lambda: _close_session(ctx, emrs, app_id, live_session))
    assert opened["applicationId"] == app_id, "the opened session names a different application"

    _close_session(ctx, emrs, app_id, live_session)
    _retire_app(ctx, emrs, app_id)

    refusal = _refusal_of(lambda: emrs.start_session(
        applicationId=app_id, clientToken=ctx.unique_name("sess-"), executionRoleArn=role_arn,
    ))
    assert refusal == (
        "ValidationException", "Session cannot be started as Application is in TERMINATED state"
    ), f"StartSession on the deleted application answered {refusal!r}"

    assert _app(emrs, app_id) == "TERMINATED", "the refused session changed the application state"
    listed = _session_ids(emrs, app_id)
    assert listed == [live_session], (
        f"the deleted application lists {len(listed)} session(s), expected only the one opened while live"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
