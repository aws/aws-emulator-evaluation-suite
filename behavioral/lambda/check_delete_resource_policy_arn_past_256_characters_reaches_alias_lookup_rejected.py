"""delete-resource-policy-arn-past-256-characters-reaches-alias-lookup-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-resource-policy-arn-past-256-characters-reaches-alias-lookup-rejected"
GROUP = "permissions"
SERVICES = ["lambda"]

_SOURCE = "def handler(event, context):\n    return 'ok'\n"
_ASSUME_BY_LAMBDA = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_NOT_ASSUMABLE_YET = "The role defined for the function cannot be assumed by Lambda."
_NO_SUCH_RESOURCE = ("ResourceNotFoundException", "The resource you requested does not exist.")


def _zip_bytes() -> bytes:
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("index.py", _SOURCE)
    return data.getvalue()


def _teardown(undo, *not_found: str):
    """Run ``undo()`` as a cleanup; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 120.0) -> None:
    """Delete log group ``name`` until consecutive reads find it gone; raise when out of budget."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"{name} still reappearing after {budget_s}s")
            time.sleep(interval_s)


def _outcome(fn):
    """("ok",) when ``fn`` succeeds, else the (code, message) of its ClientError."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    return ("ok",)


def _refused(fn):
    """(code, message) of the refusal ``fn`` draws; a success raises."""
    got = _outcome(fn)
    if got == ("ok",):
        raise AssertionError("the call was expected to be refused but succeeded")
    return got


def _new_function(lam, name: str, role_arn: str) -> str:
    """Create the function and return its ARN, waiting out IAM propagation of the role."""
    pause = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="index.handler",
                Role=role_arn, Code={"ZipFile": _zip_bytes()}, Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 9 or err["Message"] != _NOT_ASSUMABLE_YET:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


def _sids(lam, arn: str) -> list:
    doc = json.loads(lam.get_resource_policy(ResourceArn=arn)["Policy"])
    return sorted(s["Sid"] for s in doc["Statement"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteResourcePolicy answers a qualified ARN of 256 and of 257 characters alike, with a
    not-found naming the absent alias, and neither touches the function's own policy.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-behav-fn-")
    role = ctx.unique_name("sim2real-behav-role-")

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUME_BY_LAMBDA,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))

    fn_arn = _new_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    partition = fn_arn.split(":")[1]
    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "same-account-invoke",
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "lambda:InvokeFunction",
            "Resource": fn_arn,
        }],
    })
    lam.put_resource_policy(ResourceArn=fn_arn, Policy=policy)
    assert _sids(lam, fn_arn) == ["same-account-invoke"], (
        f"the stored policy holds {_sids(lam, fn_arn)!r}"
    )

    pad = 256 - len(fn_arn) - 1
    at_limit = f"{fn_arn}:{'q' * pad}"
    over = at_limit + "q"
    assert (len(at_limit), len(over)) == (256, 257), (
        f"built ARNs of {len(at_limit)} and {len(over)} characters"
    )

    # At the limit the ARN passes validation and reaches the alias lookup.
    got_at_limit = _refused(lambda: lam.delete_resource_policy(ResourceArn=at_limit))
    assert got_at_limit == (
        "ResourceNotFoundException", f"Cannot find alias arn: {at_limit}"
    ), f"a 256-character ARN of an absent alias drew {got_at_limit!r}"

    # One character past the modelled maximum the ARN still reaches the same lookup.
    got_over = _refused(lambda: lam.delete_resource_policy(ResourceArn=over))
    assert got_over == (
        "ResourceNotFoundException", f"Cannot find alias arn: {over}"
    ), f"a 257-character ARN of an absent alias drew {got_over!r}"

    assert _sids(lam, fn_arn) == ["same-account-invoke"], (
        f"after both deletes the function policy holds {_sids(lam, fn_arn)!r}"
    )

    lam.delete_resource_policy(ResourceArn=fn_arn)
    gone = _refused(lambda: lam.get_resource_policy(ResourceArn=fn_arn))
    assert gone == _NO_SUCH_RESOURCE, f"reading the deleted policy answered {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
