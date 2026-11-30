"""delete-resource-policy-malformed-revision-id-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-resource-policy-malformed-revision-id-rejected"
GROUP = "validation"
SERVICES = ["lambda"]

_BODY = "def handler(event, context):\n    return 'pong'\n"
_LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
_NOT_ASSUMABLE_YET = "The role defined for the function cannot be assumed by Lambda."


def _teardown(undo, *not_found: str):
    """Cleanup for ``undo``: a not-found code from that resource is the only quiet outcome."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _archive() -> bytes:
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("pong.py", _BODY)
    return data.getvalue()


def _refused(call) -> tuple[str, str]:
    """(code, message) of the refusal; raises when ``call`` succeeds instead."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call should have been refused; it returned {reply!r}")


def _create_function(lam, **request) -> dict:
    """CreateFunction, retried only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            return lam.create_function(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or err.get("Message") != _NOT_ASSUMABLE_YET:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _statement_ids(policy: str) -> list[str]:
    return sorted(s.get("Sid", "") for s in json.loads(policy)["Statement"])


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteResourcePolicy refuses a RevisionId that breaks the lowercase-UUID pattern and keeps the
    policy, refuses a well-formed stale one as a precondition, and deletes with the current one.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-rpol-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_LAMBDA_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-rpol-fn-")
    fn_arn = _create_function(
        lam,
        FunctionName=name,
        Runtime="python3.13",
        Role=role_arn,
        Handler="pong.handler",
        Code={"ZipFile": _archive()},
        Tags={"sim2real": CHECK},
    )["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 30})

    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "S3InvokeFromOwnAccount",
            "Effect": "Allow",
            "Principal": {"Service": "s3.amazonaws.com"},
            "Action": "lambda:InvokeFunction",
            "Resource": fn_arn,
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    })
    put = lam.put_resource_policy(ResourceArn=fn_arn, Policy=policy)
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_resource_policy(ResourceArn=fn_arn), "ResourceNotFoundException")
    )
    revision = put["RevisionId"]

    # Same length and shape as a revision id; only the leading character leaves [0-9a-f].
    malformed = "g" + revision[1:]
    got = _refused(lambda: lam.delete_resource_policy(ResourceArn=fn_arn, RevisionId=malformed))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{malformed}' at 'revisionId' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: "
        "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
    )
    assert got == expected, f"a malformed RevisionId was answered {got!r}, expected {expected!r}"

    held = lam.get_resource_policy(ResourceArn=fn_arn)
    assert held["RevisionId"] == revision, "the policy revision changed after a refused delete"
    assert _statement_ids(held["Policy"]) == ["S3InvokeFromOwnAccount"], (
        f"the policy statements became {_statement_ids(held['Policy'])!r} after a refused delete"
    )

    # The legal neighbour: a well-formed id that is not the current revision passes validation.
    stale = "0" * 8 + "-0000-0000-0000-" + "0" * 12
    assert stale != revision, "the stand-in stale revision equals the live one"
    neighbour = _refused(lambda: lam.delete_resource_policy(ResourceArn=fn_arn, RevisionId=stale))
    expected_stale = (
        "PreconditionFailedException",
        "The value of RevisionId provided doesn't match the policy's latest revision ID. "
        "Use the GetResourcePolicy API action to retrieve the current revision ID and try again.",
    )
    assert neighbour == expected_stale, (
        f"a well-formed stale RevisionId was answered {neighbour!r}, expected {expected_stale!r}"
    )

    lam.delete_resource_policy(ResourceArn=fn_arn, RevisionId=revision)
    gone = _refused(lambda: lam.get_resource_policy(ResourceArn=fn_arn))
    assert gone[0] == "ResourceNotFoundException", (
        f"GetResourcePolicy after the delete answered {gone[0]!r}, expected ResourceNotFoundException"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
