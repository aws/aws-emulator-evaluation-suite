"""cancel-statement-stops-running-statement."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-statement-stops-running-statement"
GROUP = "interactive-sessions"
SERVICES = ["glue"]

_GLUE_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "glue.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_SERVICE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"


def _gone_ok(undo, *codes):
    """Run ``undo``; only the named not-found codes mean the resource is already gone."""
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _wait_for(read, done, what, budget_s):
    """Poll ``read`` until ``done(value)``; raise naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _budget(ctx, cap):
    left = ctx.time_left()
    return cap if left is None else max(20.0, min(cap, left - 60.0))


def _session_role(ctx):
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sess-role-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_GLUE_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _drop():
        _gone_ok(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_SERVICE_POLICY), "NoSuchEntity")
        _gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")

    ctx.on_cleanup(_drop)
    iam.attach_role_policy(RoleName=name, PolicyArn=_SERVICE_POLICY)
    return arn


def _end_session(glue, session_id, budget_s):
    """Delete the session, which also stops it, and wait until it reads not found."""
    for attempt in range(10):
        try:
            glue.delete_session(Id=session_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "EntityNotFoundException":
                return
            # A session still provisioning refuses deletion until it settles.
            if code != "IllegalSessionStateException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))

    def _present():
        try:
            glue.get_session(Id=session_id)
            return True
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "EntityNotFoundException":
                return False
            raise

    _wait_for(_present, lambda p: not p, f"session {session_id} deletion", budget_s)


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data",
      "depends:aws-managed-policy:AWSGlueServiceRole")
def run(ctx) -> None:
    """CancelStatement moves a running statement to CANCELLED, ListStatements reports it so beside
    the earlier statement that completed with its output, and the session itself stays READY.
    """
    glue = ctx.client("glue")
    role_arn = _session_role(ctx)
    session_id = ctx.unique_name("sim2real-cancel-sess-")

    def _create():
        return glue.create_session(
            Id=session_id,
            Role=role_arn,
            Command={"Name": "glueetl", "PythonVersion": "3"},
            GlueVersion="5.0",
            WorkerType="G.1X",
            NumberOfWorkers=2,
            IdleTimeout=15,
            Timeout=30,
            Tags={"sim2real": CHECK},
        )

    # A new role reaches Glue's AssumeRole check after IAM propagates; retry only that refusal.
    for attempt in range(10):
        try:
            created = _create()
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda: _end_session(glue, session_id, _budget(ctx, 300.0)))
    assert created["Session"]["Id"] == session_id, f"CreateSession echoed {created['Session']!r}"

    status = _wait_for(
        lambda: glue.get_session(Id=session_id)["Session"]["Status"],
        lambda s: s != "PROVISIONING",
        f"session {session_id} provisioning",
        _budget(ctx, 420.0),
    )
    assert status == "READY", f"session {session_id} settled at {status!r}, expected READY"

    first = glue.run_statement(SessionId=session_id, Code="print(6 * 7)")["Id"]
    done = _wait_for(
        lambda: glue.get_statement(SessionId=session_id, Id=first)["Statement"],
        lambda st: st["State"] in ("AVAILABLE", "ERROR", "CANCELLED"),
        f"statement {first} completion",
        _budget(ctx, 180.0),
    )
    assert done["State"] == "AVAILABLE", f"the first statement ended as {done['State']!r}: {done!r}"
    assert done["Output"]["Data"]["TextPlain"].strip() == "42", f"statement printed {done['Output']!r}"

    slow = glue.run_statement(SessionId=session_id, Code="import time\ntime.sleep(900)")["Id"]
    assert slow != first, f"the second statement reused id {slow!r}"
    state = _wait_for(
        lambda: glue.get_statement(SessionId=session_id, Id=slow)["Statement"]["State"],
        lambda s: s != "WAITING",
        f"statement {slow} start",
        _budget(ctx, 180.0),
    )
    assert state == "RUNNING", f"a 900 s sleep statement left WAITING as {state!r}, expected RUNNING"

    cancelled = glue.cancel_statement(SessionId=session_id, Id=slow)
    assert set(cancelled) == {"ResponseMetadata"}, f"CancelStatement returned members {sorted(cancelled)!r}"

    final = _wait_for(
        lambda: glue.get_statement(SessionId=session_id, Id=slow)["Statement"],
        lambda st: st["State"] not in ("RUNNING", "CANCELLING", "WAITING"),
        f"statement {slow} cancellation",
        _budget(ctx, 180.0),
    )
    assert final["State"] == "CANCELLED", f"cancelled statement ended as {final['State']!r}: {final!r}"
    assert final["Id"] == slow, f"GetStatement returned id {final['Id']!r} for statement {slow!r}"

    listed = {s["Id"]: s["State"] for s in glue.list_statements(SessionId=session_id)["Statements"]}
    assert listed == {first: "AVAILABLE", slow: "CANCELLED"}, f"ListStatements shows {listed!r}"

    after = glue.get_session(Id=session_id)["Session"]["Status"]
    assert after == "READY", f"session {session_id} is {after!r} after the cancel, expected READY"

    _end_session(glue, session_id, _budget(ctx, 300.0))

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
