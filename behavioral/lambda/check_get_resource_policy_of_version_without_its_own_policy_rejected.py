"""get-resource-policy-of-version-without-its-own-policy-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-resource-policy-of-version-without-its-own-policy-rejected"
GROUP = "resource-policy"
SERVICES = ["lambda"]

_SOURCE = "def handler(event, context):\n    return event\n"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_MISSING = ("ResourceNotFoundException", "The resource you requested does not exist.")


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


def _refusal(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; a success raises naming what it returned."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _create(lam, name: str, role_arn: str) -> str:
    """Create the function; only a not-yet-assumable new role is retried."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _zip()}, Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))  # role propagation
    raise AssertionError("unreachable")


def _wait_ready(lam, name: str, budget_s: float = 120.0) -> None:
    """Poll until the function is Active with no update in progress."""
    deadline = time.monotonic() + budget_s
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg.get("State") == "Active" and cfg.get("LastUpdateStatus", "Successful") == "Successful":
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"function not ready: State={cfg.get('State')!r} "
                f"LastUpdateStatus={cfg.get('LastUpdateStatus')!r}"
            )
        time.sleep(1)


def _grant(sid: str, resource: str, account: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": sid,
            "Effect": "Allow",
            "Principal": {"Service": "s3.amazonaws.com"},
            "Action": "lambda:InvokeFunction",
            "Resource": resource,
            "Condition": {"StringEquals": {"aws:SourceAccount": account}},
        }],
    })


def _sid_list(text: str) -> list:
    return [s["Sid"] for s in json.loads(text)["Statement"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A version holds no policy of its own until one is put on its ARN: GetResourcePolicy refuses
    it as not found although the function and an earlier version have policies.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-rp-ver-")
    role = ctx.unique_name("sim2real-rp-ver-role-")

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn_arn = _create(lam, name, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _wait_ready(lam, name)

    first = lam.publish_version(FunctionName=name)["Version"]
    assert re.fullmatch(r"[1-9][0-9]*", first), f"PublishVersion returned Version {first!r}"
    lam.update_function_configuration(FunctionName=name, Description="second revision")
    _wait_ready(lam, name)
    second = lam.publish_version(FunctionName=name)["Version"]
    assert re.fullmatch(r"[1-9][0-9]*", second), f"PublishVersion returned Version {second!r}"
    assert int(second) > int(first), f"two publishes after a change returned {first!r} then {second!r}"
    first_arn, second_arn = f"{fn_arn}:{first}", f"{fn_arn}:{second}"

    for arn, sid in ((fn_arn, "FunctionGrant"), (first_arn, "FirstVersionGrant")):
        lam.put_resource_policy(ResourceArn=arn, Policy=_grant(sid, arn, ctx.account))
        ctx.on_cleanup(_teardown(lambda a=arn: lam.delete_resource_policy(ResourceArn=a),
                                 "ResourceNotFoundException"))

    control = lam.get_resource_policy(ResourceArn=first_arn)
    assert _sid_list(control["Policy"]) == ["FirstVersionGrant"], (
        f"the first version's policy read back as {_sid_list(control['Policy'])!r}"
    )

    got = _refusal(lambda: lam.get_resource_policy(ResourceArn=second_arn))
    assert got == _MISSING, f"GetResourcePolicy on the unpolicied version answered {got!r}"
    legacy = _refusal(lambda: lam.get_policy(FunctionName=name, Qualifier=second))
    assert legacy == _MISSING, f"GetPolicy on the unpolicied version answered {legacy!r}"
    whole = lam.get_resource_policy(ResourceArn=fn_arn)
    assert _sid_list(whole["Policy"]) == ["FunctionGrant"], (
        f"the function policy read back as {_sid_list(whole['Policy'])!r} after the refused read"
    )

    lam.put_resource_policy(ResourceArn=second_arn,
                            Policy=_grant("SecondVersionGrant", second_arn, ctx.account))
    ctx.on_cleanup(_teardown(lambda: lam.delete_resource_policy(ResourceArn=second_arn),
                             "ResourceNotFoundException"))
    now = lam.get_resource_policy(ResourceArn=second_arn)
    assert _sid_list(now["Policy"]) == ["SecondVersionGrant"], (
        f"after its own put the version's policy read {_sid_list(now['Policy'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
