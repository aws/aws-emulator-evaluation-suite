"""start-session-reused-client-token-with-changed-request-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "start-session-reused-client-token-with-changed-request-rejected"
GROUP = "session-idempotency"
SERVICES = ["emr-serverless"]

_ENDED_SESSION = ("TERMINATED", "FAILED")


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _poll(read, done, budget_s, what):
    """Read until ``done(value)``; at most 2 s between reads, raising when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _app_state(emrs, app_id):
    try:
        return emrs.get_application(applicationId=app_id)["application"]["state"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "TERMINATED"
        raise


def _retire_application(emrs, app_id):
    """Stop the application if it runs, delete it, and wait until it is TERMINATED."""
    state = _poll(lambda: _app_state(emrs, app_id), lambda s: s != "STARTING",
                  budget_s=600, what="a settled application")
    if state == "STARTED":
        emrs.stop_application(applicationId=app_id)
    _poll(lambda: _app_state(emrs, app_id), lambda s: s in ("STOPPED", "CREATED", "TERMINATED"),
          budget_s=600, what="a stopped application")
    try:
        emrs.delete_application(applicationId=app_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _poll(lambda: _app_state(emrs, app_id), lambda s: s == "TERMINATED",
          budget_s=300, what="a deleted application")


def _end_session(emrs, app_id, session_id):
    """Terminate the session unless it already ended, then wait for it to end."""
    state = emrs.get_session(applicationId=app_id, sessionId=session_id)["session"]["state"]
    if state not in _ENDED_SESSION:
        emrs.terminate_session(applicationId=app_id, sessionId=session_id)
    _poll(lambda: emrs.get_session(applicationId=app_id, sessionId=session_id)["session"]["state"],
          lambda s: s in _ENDED_SESSION, budget_s=600, what="an ended session")


def _open_session(emrs, **request):
    """StartSession, retrying only while the new execution role is not yet assumable."""
    for attempt in range(8):
        try:
            return emrs.start_session(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 7 or "Could not assume runtime role" not in err.get("Message", ""):
                raise
        time.sleep(2 ** min(attempt, 3))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartSession replayed with its client token returns the original session, but the same
    token with a changed request is refused with ValidationException and opens no second session.

    Reference: https://docs.aws.amazon.com/emr-serverless/latest/APIReference/API_StartSession.html
    """
    iam = ctx.client("iam")
    emrs = ctx.client("emr-serverless")

    role_name = ctx.unique_name("sim2real-emrs-sesstok-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "emr-serverless.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))

    app_id = emrs.create_application(
        name=ctx.unique_name("sim2real-emrs-sesstok-"),
        releaseLabel="emr-7.13.0",
        type="SPARK",
        clientToken=ctx.unique_name("app-"),
        interactiveConfiguration={"sessionEnabled": True},
        tags={"sim2real": CHECK},
    )["applicationId"]
    ctx.on_cleanup(lambda: _retire_application(emrs, app_id))
    _poll(lambda: _app_state(emrs, app_id), lambda s: s == "CREATED",
          budget_s=300, what="a CREATED application")

    token = ctx.unique_name("sess-")
    request = dict(applicationId=app_id, clientToken=token, executionRoleArn=role_arn,
                   name="notebook-first")
    session_id = _open_session(emrs, **request)["sessionId"]
    ctx.on_cleanup(lambda: _end_session(emrs, app_id, session_id))

    replay = emrs.start_session(**request)
    assert replay["sessionId"] == session_id, (
        "replaying the identical request under its client token returned a different session id"
    )

    code, message = _refusal(lambda: emrs.start_session(**{**request, "name": "notebook-second"}))
    assert code == "ValidationException", (
        f"reusing the client token with a different name gave {code!r}, expected ValidationException"
    )
    assert message == "Request did not match the original", f"refusal message was {message!r}"

    names = sorted(
        s.get("name", "")
        for page in emrs.get_paginator("list_sessions").paginate(applicationId=app_id)
        for s in page["sessions"]
    )
    assert names == ["notebook-first"], f"after the refusal the application's sessions are {names!r}"
    stored = emrs.get_session(applicationId=app_id, sessionId=session_id)["session"]
    assert stored["name"] == "notebook-first", (
        f"the refused request changed the original session's name to {stored['name']!r}"
    )

    # The changed request is legal under a fresh token.
    other_id = emrs.start_session(
        **{**request, "name": "notebook-second", "clientToken": ctx.unique_name("sess-")}
    )["sessionId"]
    ctx.on_cleanup(lambda: _end_session(emrs, app_id, other_id))
    assert other_id != session_id, "a fresh token returned the original session instead of a new one"
    second = emrs.get_session(applicationId=app_id, sessionId=other_id)["session"]
    assert second["name"] == "notebook-second", f"the new session is named {second['name']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
