"""get-resource-policy-is-scoped-to-each-qualified-arn."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-resource-policy-is-scoped-to-each-qualified-arn"
GROUP = "resource-policy"
SERVICES = ["lambda"]

_HANDLER = "def handler(event, context):\n    return event\n"
_LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _bundle() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("fn.py", _HANDLER)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """Run ``undo()``, raising on any error except the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """(code, message) ``fn`` raises; an unexpected success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got a success: {result!r}")


def _function(ctx, lam, name: str) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-rpscope-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_LAMBDA_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="fn.handler",
                Code={"ZipFile": _bundle()}, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] == "InvalidParameterValueException" and "assume" in msg:
                time.sleep(min(2 ** attempt, 10))
                continue
            raise
    else:
        raise AssertionError("the execution role never became assumable by Lambda")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + 180
    while lam.get_function_configuration(FunctionName=name)["State"] != "Active":
        assert time.monotonic() < deadline, "function did not reach Active within 180 s"
        time.sleep(2)
    return arn


def _policy(account: str, sid: str, resource: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": sid,
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
            "Action": "lambda:InvokeFunction",
            "Resource": resource,
        }],
    })


def _sids(doc: str) -> list:
    return sorted(s["Sid"] for s in json.loads(doc)["Statement"])


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A policy put on a function, a version and an alias ARN is three separate policies:
    GetResourcePolicy and GetPolicy of each ARN return only its own, and deleting one keeps the rest.
    """
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-rpscope-")
    unqualified = _function(ctx, lam, name)
    version = lam.publish_version(FunctionName=name)["Version"]
    alias = lam.create_alias(FunctionName=name, Name="live", FunctionVersion=version)
    ctx.on_cleanup(_teardown(lambda: lam.delete_alias(FunctionName=name, Name="live"),
                             "ResourceNotFoundException"))
    arns = {
        "FunctionWide": (unqualified, None),
        "VersionOne": (f"{unqualified}:{version}", version),
        "AliasLive": (alias["AliasArn"], "live"),
    }

    missing = _refused(lambda: lam.get_resource_policy(ResourceArn=arns["VersionOne"][0]))
    no_policy = ("ResourceNotFoundException", "The resource you requested does not exist.")
    assert missing == no_policy, f"a version with no policy answered {missing!r}"

    for sid, (arn, _q) in arns.items():
        lam.put_resource_policy(ResourceArn=arn, Policy=_policy(ctx.account, sid, arn))
        ctx.on_cleanup(_teardown(lambda a=arn: lam.delete_resource_policy(ResourceArn=a),
                                 "ResourceNotFoundException"))

    for sid, (arn, qualifier) in arns.items():
        got = lam.get_resource_policy(ResourceArn=arn)
        assert _sids(got["Policy"]) == [sid], (
            f"GetResourcePolicy of the {sid} ARN returned statements {_sids(got['Policy'])!r}"
        )
        kw = {"FunctionName": name} if qualifier is None else {"FunctionName": name,
                                                                 "Qualifier": qualifier}
        legacy = lam.get_policy(**kw)
        assert _sids(legacy["Policy"]) == [sid], (
            f"GetPolicy for {sid} returned statements {_sids(legacy['Policy'])!r}"
        )
        assert legacy["RevisionId"] == got["RevisionId"], (
            f"GetPolicy and GetResourcePolicy disagree on the {sid} revision"
        )

    lam.delete_resource_policy(ResourceArn=arns["AliasLive"][0])
    after = _refused(lambda: lam.get_resource_policy(ResourceArn=arns["AliasLive"][0]))
    assert after == no_policy, f"the alias policy read after its delete answered {after!r}"
    for sid in ("FunctionWide", "VersionOne"):
        kept = lam.get_resource_policy(ResourceArn=arns[sid][0])["Policy"]
        assert _sids(kept) == [sid], f"deleting the alias policy changed {sid}: {_sids(kept)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
