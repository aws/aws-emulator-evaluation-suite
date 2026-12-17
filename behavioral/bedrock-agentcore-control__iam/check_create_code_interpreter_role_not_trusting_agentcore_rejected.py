"""create-code-interpreter-role-not-trusting-agentcore-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-code-interpreter-role-not-trusting-agentcore-rejected"
GROUP = "iam-trust"
SERVICES = ["bedrock-agentcore-control", "iam"]

_FOREIGN_PRINCIPAL = "lambda.amazonaws.com"
_AGENTCORE_PRINCIPAL = "bedrock-agentcore.amazonaws.com"


def _trust(principal: str) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
            ],
        }
    )


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_interpreter(control, interpreter_id: str) -> None:
    """Delete the interpreter once it settles and wait until reads report it gone."""
    deadline = time.monotonic() + 150
    while True:
        try:
            state = control.get_code_interpreter(codeInterpreterId=interpreter_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if state in ("READY", "CREATE_FAILED", "DELETE_FAILED"):
            try:
                control.delete_code_interpreter(codeInterpreterId=interpreter_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        if time.monotonic() > deadline:
            raise AssertionError(f"code interpreter still readable ({state}) after 150 s")
        time.sleep(2)


def _custom_names(control) -> set:
    names, token = set(), None
    while True:
        kwargs = {"type": "CUSTOM", **({"nextToken": token} if token else {})}
        page = control.list_code_interpreters(**kwargs)
        names.update(item["name"] for item in page["codeInterpreterSummaries"])
        token = page.get("nextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateCodeInterpreter refuses an executionRoleArn that AgentCore may not assume, creates
    nothing, and accepts the same request once the role's trust names AgentCore.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/APIReference/API_CreateCodeInterpreter.html
    """
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")

    role_name = ctx.unique_name("sim2real-xsvc-citrust-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=_trust(_FOREIGN_PRINCIPAL),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    name = "sim2real_xsvc_" + ctx.unique_name("c").replace("-", "_")
    request = {
        "name": name,
        "executionRoleArn": role_arn,
        "networkConfiguration": {"networkMode": "SANDBOX"},
        "tags": {"sim2real": CHECK},
    }
    try:
        accepted = control.create_code_interpreter(**request)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(lambda iid=accepted["codeInterpreterId"]: _drop_interpreter(control, iid))
        raise AssertionError(
            f"CreateCodeInterpreter accepted a role only {_FOREIGN_PRINCIPAL} may assume: "
            f"status {accepted.get('status')!r}"
        )
    expected = (
        "ValidationException",
        f"CodeInterpreter role validation failed for '{role_arn}'. Please verify that the role "
        "exists and its trust policy allows assumption by this service",
    )
    assert got == expected, f"expected {expected!r} for an untrusted role, got {got!r}"
    assert name not in _custom_names(control), f"{name!r} is listed although its create was refused"

    iam.update_assume_role_policy(RoleName=role_name, PolicyDocument=_trust(_AGENTCORE_PRINCIPAL))

    # IAM exposes no condition for a trust change becoming effective: retry the refusal it causes.
    made = None
    for attempt in range(10):
        try:
            made = control.create_code_interpreter(**request)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message", "")) != expected:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert made is not None, "the create was still refused 10 attempts after the trust named AgentCore"
    interpreter_id = made["codeInterpreterId"]
    ctx.on_cleanup(lambda iid=interpreter_id: _drop_interpreter(control, iid))

    deadline = time.monotonic() + 180
    while True:
        read = control.get_code_interpreter(codeInterpreterId=interpreter_id)
        if read["status"] == "READY" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert read["status"] == "READY", f"expected READY, got {read['status']!r}"
    assert read["executionRoleArn"] == role_arn, (
        "GetCodeInterpreter reports another executionRoleArn than the one sent"
    )
    assert name in _custom_names(control), f"{name!r} missing from ListCodeInterpreters(CUSTOM)"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
