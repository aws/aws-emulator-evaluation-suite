"""add-permission-event-source-token-outside-pattern-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-permission-event-source-token-outside-pattern-rejected"
GROUP = "validation"
SERVICES = ["lambda"]

_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_SOURCE = "def handler(event, context):\n    return {'ok': True}\n"


def _package(source: str) -> bytes:
    """A zip archive holding ``source`` as ``main.py``."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        entry = zipfile.ZipInfo("main.py", date_time=(2021, 6, 1, 0, 0, 0))
        entry.external_attr = 0o644 << 16
        archive.writestr(entry, source)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_function(lam, name: str):
    """Delete function ``name`` and wait until a read no longer finds it."""

    def undo() -> None:
        try:
            lam.delete_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        deadline = time.monotonic() + 30
        while True:
            try:
                lam.get_function(FunctionName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"function {name} still readable 30 s after its delete")
            time.sleep(3)

    return undo


def _create_with_fresh_role(lam, **kwargs):
    """CreateFunction, waiting out the window in which a new role is not yet assumable."""
    pause = 2.0
    for _ in range(9):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == "InvalidParameterValueException" and "cannot be assumed" in err["Message"]:
                time.sleep(pause)
                pause = min(pause * 2, 16.0)
                continue
            raise
    raise AssertionError("the new execution role never became assumable by Lambda")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _statements(lam, name: str) -> list:
    """The statements of the function's resource policy, or [] when it has none."""
    try:
        policy = lam.get_policy(FunctionName=name)["Policy"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise
    return json.loads(policy)["Statement"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AddPermission refuses an EventSourceToken holding a space, outside the token pattern, and
    adds no statement; the same token with '-' in its place lands as a condition on the statement.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-esttok-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=_ASSUME,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-esttok-fn-")
    ctx.on_cleanup(_remove_function(lam, fn))
    _create_with_fresh_role(
        lam,
        FunctionName=fn,
        Runtime="python3.13",
        Role=role_arn,
        Handler="main.handler",
        Code={"ZipFile": _package(_SOURCE)},
        Tags={"sim2real": CHECK},
    )

    legal_token = "skill.Token_7-a"
    illegal_token = "skill.Token_7 a"
    grant = {"FunctionName": fn, "Action": "lambda:InvokeFunction", "Principal": ctx.account}

    lam.add_permission(StatementId="with-token", EventSourceToken=legal_token, **grant)
    ctx.on_cleanup(_teardown(
        lambda: lam.remove_permission(FunctionName=fn, StatementId="with-token"),
        "ResourceNotFoundException",
    ))
    by_sid = {s["Sid"]: s for s in _statements(lam, fn)}
    assert set(by_sid) == {"with-token"}, f"policy statement ids are {sorted(by_sid)!r}"
    condition = by_sid["with-token"].get("Condition")
    assert condition == {"StringEquals": {"lambda:EventSourceToken": legal_token}}, (
        f"the accepted token produced condition {condition!r}"
    )

    got = _refusal(lambda: lam.add_permission(
        StatementId="bad-token", EventSourceToken=illegal_token, **grant
    ))
    ctx.on_cleanup(_teardown(
        lambda: lam.remove_permission(FunctionName=fn, StatementId="bad-token"),
        "ResourceNotFoundException",
    ))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{illegal_token}' at 'eventSourceToken' failed to "
        r"satisfy constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9._\-]+",
    ), (
        f"the token {illegal_token!r} was refused with {got!r}"
    )

    after = sorted(s["Sid"] for s in _statements(lam, fn))
    assert after == ["with-token"], f"after the refused grant the policy holds {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
