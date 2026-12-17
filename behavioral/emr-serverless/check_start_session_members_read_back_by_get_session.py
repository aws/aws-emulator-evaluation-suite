"""start-session-members-read-back-by-get-session."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-session-members-read-back-by-get-session"
GROUP = "relation"
SERVICES = ["emr-serverless"]

_RELEASE = "emr-7.13.0"
_SESSION_TIMEOUT_S = 600.0
_STOP_TIMEOUT_S = 300.0
_SESSION_READY = ("STARTED", "IDLE", "BUSY")
_SESSION_ENDED = ("TERMINATED", "FAILED")


def _poll(read, done, budget_s: float, what: str):
    """Read until ``done`` holds; raise quoting the last value once ``budget_s`` is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last {value!r}")
        time.sleep(2)


def _gone(exc: ClientError) -> bool:
    return exc.response["Error"]["Code"] == "ResourceNotFoundException"


def _close_session(emrs, app_id: str, session_id: str) -> None:
    """Terminate the session unless it already ended, and wait for it to end."""
    try:
        state = emrs.get_session(applicationId=app_id, sessionId=session_id)["session"]["state"]
        if state not in _SESSION_ENDED + ("TERMINATING",):
            emrs.terminate_session(applicationId=app_id, sessionId=session_id)
        _poll(
            lambda: emrs.get_session(applicationId=app_id, sessionId=session_id)["session"]["state"],
            lambda s: s in _SESSION_ENDED, _STOP_TIMEOUT_S, "session ended",
        )
    except ClientError as exc:
        if not _gone(exc):
            raise


def _retire_application(emrs, app_id: str) -> None:
    """Stop the application once it has settled, wait for STOPPED, then delete it."""
    def state() -> str:
        return emrs.get_application(applicationId=app_id)["application"]["state"]

    try:
        now = _poll(state, lambda s: s not in ("CREATING", "STARTING", "STOPPING"),
                    _STOP_TIMEOUT_S, "application settled")
        if now == "STARTED":
            emrs.stop_application(applicationId=app_id)
            _poll(state, lambda s: s == "STOPPED", _STOP_TIMEOUT_S, "application STOPPED")
        emrs.delete_application(applicationId=app_id)
    except ClientError as exc:
        if not _gone(exc):
            raise


def _role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-emrs-sessrel-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "emr-serverless.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def drop() -> None:
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(drop)
    return arn


def _open(emrs, request: dict) -> dict:
    """StartSession, retried a bounded number of times while a new role is not yet assumable."""
    for attempt in range(8):
        try:
            return emrs.start_session(**request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetSession returns each member StartSession set with the value it was given, while the
    session is up and after it is terminated.
    """
    iam = ctx.client("iam")
    emrs = ctx.client("emr-serverless")
    left = ctx.time_left()
    left = _SESSION_TIMEOUT_S + 4 * _STOP_TIMEOUT_S if left is None else left
    role_arn = _role(ctx, iam)

    app = emrs.create_application(
        name=ctx.unique_name("sim2real-emrs-sessrel-"),
        releaseLabel=_RELEASE,
        type="SPARK",
        clientToken=ctx.unique_name("sim2real-create-"),
        interactiveConfiguration={"sessionEnabled": True},
        autoStopConfiguration={"enabled": True, "idleTimeoutMinutes": 1},
        tags={"sim2real": CHECK},
    )
    app_id = app["applicationId"]
    ctx.on_cleanup(lambda a=app_id: _retire_application(emrs, a))
    assert re.fullmatch(r"[0-9a-z]+", app_id), f"applicationId {app_id!r} is not [0-9a-z]+"
    partition = app["arn"].split(":")[1]

    _poll(lambda: emrs.get_application(applicationId=app_id)["application"]["state"],
          lambda s: s == "CREATED", _STOP_TIMEOUT_S, "application CREATED")
    emrs.start_application(applicationId=app_id)
    _poll(lambda: emrs.get_application(applicationId=app_id)["application"]["state"],
          lambda s: s == "STARTED", _STOP_TIMEOUT_S, "application STARTED")

    sent = {
        "name": ctx.unique_name("sim2real-sess-"),
        "idleTimeoutMinutes": 20,
        "configurationOverrides": {
            "runtimeConfiguration": [
                {"classification": "spark-defaults", "properties": {"spark.sql.shuffle.partitions": "5"}},
            ],
        },
        "tags": {"sim2real": CHECK, "relation": "start-session"},
    }
    opened = _open(emrs, {
        "applicationId": app_id, "clientToken": ctx.unique_name("sim2real-sess-tok-"),
        "executionRoleArn": role_arn, **sent,
    })
    session_id = opened["sessionId"]
    ctx.on_cleanup(lambda a=app_id, s=session_id: _close_session(emrs, a, s))
    assert re.fullmatch(r"[0-9a-z]+", session_id), f"sessionId {session_id!r} is not [0-9a-z]+"
    assert opened["applicationId"] == app_id, (
        f"StartSession answered applicationId {opened['applicationId']!r}, not its application"
    )
    assert re.fullmatch(
        rf"arn:{re.escape(partition)}:emr-serverless:{re.escape(ctx.region)}:{ctx.account}:"
        rf"/applications/{re.escape(app_id)}/sessions/{re.escape(session_id)}",
        opened["arn"],
    ), f"StartSession answered an ARN of an unexpected form: {opened['arn']!r}"

    def compare(session: dict, phase: str) -> None:
        differ = {m: (v, session.get(m)) for m, v in sent.items() if session.get(m) != v}
        assert differ == {}, f"GetSession {phase} differs from StartSession (sent, read): {differ!r}"
        ident = (session["applicationId"], session["sessionId"], session["arn"],
                 session["executionRoleArn"], session["releaseLabel"])
        assert ident == (app_id, session_id, opened["arn"], role_arn, _RELEASE), (
            f"GetSession {phase} identity, role and release are {ident!r}"
        )

    up = _poll(
        lambda: emrs.get_session(applicationId=app_id, sessionId=session_id)["session"],
        lambda s: s["state"] in _SESSION_READY + _SESSION_ENDED,
        max(60.0, min(_SESSION_TIMEOUT_S, left - 3 * _STOP_TIMEOUT_S)), "session ready",
    )
    assert up["state"] in _SESSION_READY, (
        f"the session ended {up['state']!r} before it was ready: {up.get('stateDetails')!r}"
    )
    compare(up, "while ready")

    emrs.terminate_session(applicationId=app_id, sessionId=session_id)
    ended = _poll(
        lambda: emrs.get_session(applicationId=app_id, sessionId=session_id)["session"],
        lambda s: s["state"] in _SESSION_ENDED, _STOP_TIMEOUT_S, "session ended",
    )
    assert ended["state"] == "TERMINATED", f"the terminated session reads {ended['state']!r}"
    compare(ended, "after termination")

    _retire_application(emrs, app_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
