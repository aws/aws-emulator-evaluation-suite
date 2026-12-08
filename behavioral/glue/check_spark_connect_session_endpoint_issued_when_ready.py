"""spark-connect-session-endpoint-issued-when-ready."""
from __future__ import annotations

import json
import re
import time
import urllib.parse
from datetime import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "spark-connect-session-endpoint-issued-when-ready"
GROUP = "interactive-sessions"
SERVICES = ["glue"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "glue.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_POLICY_ARN = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
_TOKEN = re.compile(r"^\S+$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where only the named not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _make_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-glue-sc-role-")[:64]
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_POLICY_ARN)
    ctx.on_cleanup(
        _teardown(
            lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_POLICY_ARN), "NoSuchEntity"
        )
    )
    return arn


def _create_session(ctx, glue, session_id: str, role_arn: str) -> dict:
    """CreateSession, retried only while the new role is not yet assumable by Glue."""
    for attempt in range(8):
        try:
            return glue.create_session(
                Id=session_id,
                Role=role_arn,
                Command={"Name": "glueetl", "PythonVersion": "3"},
                GlueVersion="5.1",
                SessionType="SPARK_CONNECT",
                WorkerType="G.1X",
                NumberOfWorkers=2,
                IdleTimeout=5,
                Description="sim2real spark connect session",
                Tags={"sim2real": CHECK},
            )["Session"]
        except ClientError as exc:
            # IAM propagation: a just-created role can be refused for a few seconds.
            if exc.response["Error"]["Code"] not in ("InvalidInputException", "AccessDeniedException"):
                raise
            if attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _session_status(glue, session_id: str, wanted: set[str], budget_s: float) -> dict:
    """Poll GetSession until its Status is in ``wanted``; raise naming the last Status on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        session = glue.get_session(Id=session_id)["Session"]
        if session["Status"] in wanted:
            return session
        if time.monotonic() > deadline:
            raise AssertionError(f"session still {session['Status']!r} after {budget_s:.0f} s")
        time.sleep(2)


def _stop_and_delete(glue, session_id: str, budget_s: float) -> None:
    """Stop the session if it still runs, wait for a terminal status, then delete it."""
    try:
        session = glue.get_session(Id=session_id)["Session"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "EntityNotFoundException":
            return
        raise
    if session["Status"] in ("PROVISIONING", "READY"):
        if session["Status"] == "PROVISIONING":
            session = _session_status(glue, session_id, {"READY", "FAILED", "TIMEOUT"}, budget_s)
        if session["Status"] == "READY":
            glue.stop_session(Id=session_id)
    _session_status(glue, session_id, {"STOPPED", "FAILED", "TIMEOUT"}, budget_s)
    glue.delete_session(Id=session_id)


@tags(
    "axis:happy-path",
    "cap:c4",
    "concern:representation",
    "depends:aws-managed-policy:AWSGlueServiceRole",
    "plane:control",
)
def run(ctx) -> None:
    """A READY Spark Connect session hands out an sc:// endpoint and an auth token expiring after the
    session's creation; the session reads back as created, and once deleted neither it nor its
    endpoint is found.
    """
    iam = ctx.client("iam")
    glue = ctx.client("glue")
    role_arn = _make_role(ctx, iam)

    session_id = ctx.unique_name("sim2real-glue-sc-")
    created = _create_session(ctx, glue, session_id, role_arn)
    ctx.on_cleanup(
        _teardown(
            lambda: _stop_and_delete(glue, session_id, max(60.0, ctx.time_left() - 30)),
            "EntityNotFoundException",
        )
    )
    assert created["Id"] == session_id, f"CreateSession echoed Id {created.get('Id')!r}"

    ready = _session_status(
        glue, session_id, {"READY", "FAILED", "TIMEOUT"}, max(60.0, ctx.time_left() - 120)
    )
    assert ready["Status"] == "READY", (
        f"session reached {ready['Status']!r}, not READY: {ready.get('ErrorMessage')!r}"
    )
    assert ready.get("SessionType") == "SPARK_CONNECT", (
        f"GetSession reports SessionType {ready.get('SessionType')!r}"
    )
    assert ready.get("GlueVersion") == "5.1", f"GetSession reports GlueVersion {ready.get('GlueVersion')!r}"
    assert ready.get("Role") == role_arn, "GetSession reports a Role other than the one passed"

    endpoint = glue.get_session_endpoint(SessionId=session_id)["SparkConnect"]
    url = urllib.parse.urlsplit(endpoint.get("Url", ""))
    assert url.scheme == "sc", f"endpoint URL scheme is {url.scheme!r}, expected 'sc'"
    assert url.hostname, f"endpoint URL carries no host: shape {sorted(endpoint)!r}"
    token = endpoint.get("AuthToken")
    assert isinstance(token, str) and _TOKEN.match(token), (
        f"AuthToken is not a non-empty whitespace-free string: {type(token).__name__}"
    )
    expires = endpoint.get("AuthTokenExpirationTime")
    created_on = ready.get("CreatedOn")
    assert isinstance(expires, datetime), f"AuthTokenExpirationTime is {type(expires).__name__}"
    assert isinstance(created_on, datetime), f"GetSession CreatedOn is {type(created_on).__name__}"
    assert expires > created_on, "the auth token expires no later than the session was created"

    _stop_and_delete(glue, session_id, max(60.0, ctx.time_left() - 30))
    code, msg = _error(lambda: glue.get_session(Id=session_id))
    assert code == "EntityNotFoundException", f"GetSession after delete gave {code!r}: {msg!r}"
    assert msg == f"Session {session_id} not found.", f"GetSession after delete said {msg!r}"
    code, msg = _error(lambda: glue.get_session_endpoint(SessionId=session_id))
    assert code == "EntityNotFoundException", f"GetSessionEndpoint after delete gave {code!r}: {msg!r}"
    assert msg == f"Session {session_id} not found.", f"GetSessionEndpoint after delete said {msg!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
