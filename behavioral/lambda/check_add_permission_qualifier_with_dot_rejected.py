"""add-permission-qualifier-with-dot-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-permission-qualifier-with-dot-rejected"
GROUP = "resource-policy"
SERVICES = ["lambda"]

_QUALIFIER_PATTERN = r"\$(LATEST(\.PUBLISHED)?)|[a-zA-Z0-9-_$]+"

_SOURCE = "def main(event, context):\n    return 'ok'\n"


def _expect_refused(call):
    """Run ``call``; return (code, message) of its ClientError, failing if it succeeds."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got a success: {answer!r}")


def _undo(fn, *gone_codes):
    def _run():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _zip_bytes() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr("entry.py", _SOURCE)
    return out.getvalue()


def _role(ctx) -> str:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-qualdot-role-")
    doc = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "sts:AssumeRole",
            "Principal": {"Service": "lambda.amazonaws.com"},
        }],
    }
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(doc),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    return role["Arn"]


def _deploy(ctx, lam, name: str, role_arn: str) -> None:
    """CreateFunction, retried with backoff only while the fresh role is not yet assumable."""
    created = False
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="entry.main",
                Code={"ZipFile": _zip_bytes()},
                Tags={"sim2real": CHECK},
            )
            created = True
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            if "cannot be assumed" not in exc.response["Error"]["Message"]:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert created, "Lambda never accepted the freshly created execution role"
    ctx.on_cleanup(_undo(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 120}
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AddPermission refuses a Qualifier containing a dot and stores no statement anywhere,
    while the same grant on an alias named with legal characters lands on that alias's policy."""
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-qualdot-")
    _deploy(ctx, lam, name, _role(ctx))
    version = lam.publish_version(FunctionName=name)["Version"]
    lam.create_alias(FunctionName=name, Name="live", FunctionVersion=version)

    code, message = _expect_refused(lambda: lam.add_permission(
        FunctionName=name,
        StatementId="dotted",
        Action="lambda:InvokeFunction",
        Principal="events.amazonaws.com",
        SourceAccount=ctx.account,
        Qualifier="live.v2",
    ))
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value 'live.v2' at 'qualifier' failed to satisfy "
        f"constraint: Member must satisfy regular expression pattern: {_QUALIFIER_PATTERN}",
    ), f"a dotted Qualifier was answered with {code!r}: {message!r}"

    for qualifier in (None, version, "live"):
        kwargs = {"FunctionName": name}
        if qualifier:
            kwargs["Qualifier"] = qualifier
        code, message = _expect_refused(lambda kw=kwargs: lam.get_policy(**kw))
        assert (code, message) == (
            "ResourceNotFoundException",
            "The resource you requested does not exist.",
        ), f"policy read for qualifier {qualifier!r} after the refusal gave {code!r}: {message!r}"

    lam.add_permission(
        FunctionName=name,
        StatementId="plain",
        Action="lambda:InvokeFunction",
        Principal="events.amazonaws.com",
        SourceAccount=ctx.account,
        Qualifier="live",
    )
    policy = json.loads(lam.get_policy(FunctionName=name, Qualifier="live")["Policy"])
    found = [(s["Sid"], s["Resource"]) for s in policy["Statement"]]
    alias_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{name}:live"
    assert found == [("plain", alias_arn)], (
        f"the alias policy holds {len(found)} statement(s) with sids "
        f"{[sid for sid, _ in found]!r}, or a resource other than the alias ARN"
    )
    code, message = _expect_refused(lambda: lam.get_policy(FunctionName=name))
    assert code == "ResourceNotFoundException" and message == (
        "The resource you requested does not exist."
    ), f"the unqualified function gained a policy from the alias grant: {code!r}: {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
