"""stopped-session-endpoint-request-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stopped-session-endpoint-request-rejected"
GROUP = "interactive-sessions"
SERVICES = ["glue"]

_ASSUME = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "glue.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)
_SERVICE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"


def _gone_ok(undo, *absent_codes: str):
    """Wrap ``undo`` so it returns on the listed absent codes and raises on any other failure."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """Code and message of the error ``fn`` raises; returning normally is a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to fail but returned {out!r}")


def _wait_status(glue, sid: str, targets: set[str], budget_s: float) -> str:
    """Poll the session's Status until it is in ``targets``; raise naming the last one on timeout."""
    end = time.monotonic() + budget_s
    while True:
        status = glue.get_session(Id=sid)["Session"]["Status"]
        if status in targets:
            return status
        if time.monotonic() > end:
            raise AssertionError(f"session still {status!r} after {budget_s:.0f} s")
        time.sleep(2)


def _retire(glue, sid: str, budget_s: float) -> None:
    """Bring the session to a terminal status, then delete it."""
    try:
        status = glue.get_session(Id=sid)["Session"]["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "EntityNotFoundException":
            return
        raise
    if status == "PROVISIONING":
        status = _wait_status(glue, sid, {"READY", "FAILED", "TIMEOUT"}, budget_s)
    if status == "READY":
        glue.stop_session(Id=sid)
    _wait_status(glue, sid, {"STOPPED", "FAILED", "TIMEOUT"}, budget_s)
    glue.delete_session(Id=sid)


@tags(
    "axis:rejection",
    "cap:c4",
    "concern:negative-classes",
    "depends:aws-managed-policy:AWSGlueServiceRole",
    "plane:control",
)
def run(ctx) -> None:
    """GetSessionEndpoint serves a READY Spark Connect session and refuses the same session once
    it is STOPPED, with IllegalSessionStateException; the refusal leaves the session STOPPED.
    """
    iam = ctx.client("iam")
    glue = ctx.client("glue")

    role = ctx.unique_name("sim2real-glue-scstop-")[:64]
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUME, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_SERVICE_POLICY)
    ctx.on_cleanup(
        _gone_ok(lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_SERVICE_POLICY), "NoSuchEntity")
    )

    sid = ctx.unique_name("sim2real-glue-scstop-")
    for attempt in range(8):
        try:
            glue.create_session(
                Id=sid,
                Role=role_arn,
                Command={"Name": "glueetl", "PythonVersion": "3"},
                GlueVersion="5.1",
                SessionType="SPARK_CONNECT",
                WorkerType="G.1X",
                NumberOfWorkers=2,
                IdleTimeout=5,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A role created moments ago may not be assumable yet.
            if exc.response["Error"]["Code"] not in ("InvalidInputException", "AccessDeniedException") or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(
        _gone_ok(lambda: _retire(glue, sid, max(60.0, ctx.time_left() - 30)), "EntityNotFoundException")
    )

    status = _wait_status(glue, sid, {"READY", "FAILED", "TIMEOUT"}, max(60.0, ctx.time_left() - 150))
    assert status == "READY", f"session reached {status!r} instead of READY"

    control = glue.get_session_endpoint(SessionId=sid)["SparkConnect"]
    assert control.get("Url", "").startswith("sc://"), "a READY session returned no sc:// endpoint"

    glue.stop_session(Id=sid)
    status = _wait_status(glue, sid, {"STOPPED", "FAILED", "TIMEOUT"}, max(60.0, ctx.time_left() - 90))
    assert status == "STOPPED", f"StopSession left the session {status!r}"

    code, msg = _refusal(lambda: glue.get_session_endpoint(SessionId=sid))
    assert code == "IllegalSessionStateException", f"endpoint of a STOPPED session gave {code!r}: {msg!r}"
    assert msg == f"Session is not ready, session_id={sid}, status=STOPPED", f"refusal message was {msg!r}"

    after = glue.get_session(Id=sid)["Session"]["Status"]
    assert after == "STOPPED", f"the refused request moved the session to {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
