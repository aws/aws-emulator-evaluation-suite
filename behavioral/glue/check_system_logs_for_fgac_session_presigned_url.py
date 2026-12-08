"""system-logs-for-fgac-session-presigned-url."""
from __future__ import annotations

import json
import time
import urllib.parse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "system-logs-for-fgac-session-presigned-url"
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
_MANAGED = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"


def _ignore(undo, *codes):
    """Call ``undo``; a ClientError other than the listed not-found codes propagates."""
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _poll(read, stop, label, budget_s):
    """Re-read until ``stop`` holds for the value; raise with the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    nap = 1.0
    while True:
        value = read()
        if stop(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{label}: last read {value!r} after {budget_s:.0f}s")
        time.sleep(nap)
        nap = min(nap * 1.5, 10.0)


def _within(ctx, cap):
    left = ctx.time_left()
    return cap if left is None else max(20.0, min(cap, left - 60.0))


def _runtime_role(ctx):
    """A Glue runtime role that may also ask Lake Formation for data access."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-fgac-sess-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _remove():
        _ignore(lambda: iam.delete_role_policy(RoleName=name, PolicyName="lf-data-access"), "NoSuchEntity")
        _ignore(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_MANAGED), "NoSuchEntity")
        _ignore(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")

    ctx.on_cleanup(_remove)
    iam.attach_role_policy(RoleName=name, PolicyArn=_MANAGED)
    iam.put_role_policy(
        RoleName=name,
        PolicyName="lf-data-access",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["lakeformation:GetDataAccess"], "Resource": "*"}],
        }),
    )
    return arn


def _close_session(glue, sid, budget_s):
    """Delete the session, stopping it if it runs, and wait until it reads not found."""
    for attempt in range(10):
        try:
            glue.delete_session(Id=sid)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "EntityNotFoundException":
                return
            # Deletion waits for a provisioning session to settle.
            if code != "IllegalSessionStateException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))

    def _exists():
        try:
            glue.get_session(Id=sid)
            return True
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "EntityNotFoundException":
                return False
            raise

    _poll(_exists, lambda e: not e, f"session {sid} delete", budget_s)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data", "depends:aws-managed-policy:AWSGlueServiceRole")
def run(ctx) -> None:
    """GetSystemLogsForSession on a Lake Formation fine-grained access session returns SystemLogsUrl,
    a presigned HTTPS URL valid for one hour, while the session is still active.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/debugging-fgac-jobs-sessions.html
    """
    glue = ctx.client("glue")
    role_arn = _runtime_role(ctx)
    sid = ctx.unique_name("sim2real-fgac-sess-")

    for attempt in range(10):
        try:
            glue.create_session(
                Id=sid,
                Role=role_arn,
                Command={"Name": "glueetl", "PythonVersion": "3"},
                GlueVersion="5.0",
                WorkerType="G.1X",
                NumberOfWorkers=4,
                IdleTimeout=15,
                Timeout=30,
                DefaultArguments={"--enable-lakeformation-fine-grained-access": "true"},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # Glue verifies it can assume the new role; that check passes once IAM propagates.
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda: _close_session(glue, sid, _within(ctx, 300.0)))

    status = _poll(lambda: glue.get_session(Id=sid)["Session"]["Status"], lambda s: s != "PROVISIONING",
                   f"session {sid} provisioning", _within(ctx, 480.0))
    assert status == "READY", f"fine-grained access session settled at {status!r}, expected READY"

    stmt = glue.run_statement(SessionId=sid, Code="print(spark.range(5).count())")["Id"]
    result = _poll(lambda: glue.get_statement(SessionId=sid, Id=stmt)["Statement"],
                   lambda st: st["State"] in ("AVAILABLE", "ERROR", "CANCELLED"),
                   f"statement {stmt}", _within(ctx, 240.0))
    assert result["State"] == "AVAILABLE", f"statement ended {result['State']!r}: {result!r}"
    assert result["Output"]["Data"]["TextPlain"].strip() == "5", f"statement printed {result['Output']!r}"

    logs = glue.get_system_logs_for_session(Id=sid)
    url = logs["SystemLogsUrl"]
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qs(parts.query)
    assert parts.scheme == "https", f"SystemLogsUrl scheme is {parts.scheme!r}: {url[:80]!r}"
    assert parts.hostname, f"SystemLogsUrl has no host: {url[:80]!r}"
    assert query.get("X-Amz-Algorithm") == ["AWS4-HMAC-SHA256"], (
        f"SystemLogsUrl is not SigV4-presigned; query keys {sorted(query)!r}"
    )
    expires = query.get("X-Amz-Expires", ["0"])[0]
    # The guide documents one hour; the signer may count it from a second before the answer.
    assert expires.isdigit() and 3540 <= int(expires) <= 3600, (
        f"SystemLogsUrl expires in {expires!r} s, expected about the documented hour"
    )
    assert "X-Amz-Signature" in query, f"SystemLogsUrl carries no signature; query keys {sorted(query)!r}"

    after = glue.get_session(Id=sid)["Session"]
    assert after["Status"] == "READY", f"session read {after['Status']!r} after the system logs call"
    flag = after.get("DefaultArguments", {}).get("--enable-lakeformation-fine-grained-access")
    assert flag == "true", f"session fine-grained access argument reads {flag!r}, it was created 'true'"

    _close_session(glue, sid, _within(ctx, 300.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
