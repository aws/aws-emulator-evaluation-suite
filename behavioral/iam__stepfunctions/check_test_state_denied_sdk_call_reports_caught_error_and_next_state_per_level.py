"""test-state-denied-sdk-call-reports-caught-error-and-next-state-per-level."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-state-denied-sdk-call-reports-caught-error-and-next-state-per-level"
GROUP = "test-state"
SERVICES = ["iam", "stepfunctions"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_PROPAGATION_ATTEMPTS = 10


def _make_role(ctx, iam) -> tuple[str, str]:
    """A role Step Functions may assume that is allowed iam:GetRole on itself and nothing else."""
    name = ctx.unique_name("sim2real-xsvc-tsr-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_TAG)["Role"]["Arn"]
    ctx.on_cleanup(lambda n=name: _gone_ok(lambda: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="read-self", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "iam:GetRole", "Resource": arn}]}))
    ctx.on_cleanup(lambda n=name: _gone_ok(
        lambda: iam.delete_role_policy(RoleName=n, PolicyName="read-self"), "NoSuchEntity"))
    return name, arn


def _make_ungranted_role(ctx, iam) -> str:
    """A second role that exists but that no policy of the first role lets it read."""
    name = ctx.unique_name("sim2real-xsvc-tsx-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG)
    ctx.on_cleanup(lambda n=name: _gone_ok(lambda: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return name


def _gone_ok(undo, *not_found: str) -> None:
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in not_found:
            raise


_PROPAGATING = ("not authorized to assume the provided role",
                "The security token included in the request is invalid")


def _assumed(result: dict) -> bool:
    """False while the new role cannot yet be assumed or its session is not yet accepted."""
    cause = result.get("cause", "")
    return not any(symptom in cause for symptom in _PROPAGATING)


def _test(sfn, definition: str, role_arn: str, role_name: str, level: str) -> dict:
    """One TestState call, retried only while the new role and its policy propagate."""
    delay = 1.0
    last = None
    for _ in range(_PROPAGATION_ATTEMPTS):
        try:
            last = sfn.test_state(definition=definition, roleArn=role_arn,
                                  input=json.dumps({"roleName": role_name}),
                                  inspectionLevel=level)
            if _assumed(last):
                return last
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            last = exc.response["Error"]
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"{level}: Step Functions never assumed the new role: {last!r}")


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Task whose role may not read another existing role reports CAUGHT_ERROR, an AccessDenied
    cause for iam:GetRole and the Catch's nextState at INFO, DEBUG and TRACE alike, beside the
    permitted read's SUCCEEDED and its Next.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/test-state-isolation.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role_name, role_arn = _make_role(ctx, iam)
    stranger = _make_ungranted_role(ctx, iam)
    denied_action = (f"is not authorized to perform: iam:GetRole on resource: role {stranger} "
                     "because no identity-based policy allows the iam:GetRole action")

    definition = json.dumps({
        "Type": "Task",
        "Resource": "arn:aws:states:::aws-sdk:iam:getRole",
        "Parameters": {"RoleName.$": "$.roleName"},
        "Catch": [{"ErrorEquals": ["States.ALL"], "Next": "Refused"}],
        "Next": "Allowed",
    })
    for level in ("INFO", "DEBUG", "TRACE"):
        granted = _test(sfn, definition, role_arn, role_name, level)
        assert granted["status"] == "SUCCEEDED", f"{level}: permitted read gave {granted!r}"
        assert granted.get("nextState") == "Allowed", (
            f"{level}: permitted read nextState {granted.get('nextState')!r}, expected 'Allowed'")
        read_back = json.loads(granted["output"])["Role"]
        assert read_back["RoleName"] == role_name and read_back["Arn"] == role_arn, (
            f"{level}: getRole output named {read_back.get('RoleName')!r}, not the role itself")

        refused = _test(sfn, definition, role_arn, stranger, level)
        assert refused["status"] == "CAUGHT_ERROR", (
            f"{level}: read of a role outside the grant gave status {refused['status']!r}")
        assert refused.get("nextState") == "Refused", (
            f"{level}: caught error nextState {refused.get('nextState')!r}, expected 'Refused'")
        assert refused.get("error") == "Iam.IamException", (
            f"{level}: caught error name {refused.get('error')!r}, expected 'Iam.IamException'")
        cause = refused.get("cause", "")
        assert denied_action in cause and "(Service: Iam, Status Code: 403," in cause, (
            f"{level}: caught cause of {len(cause)} characters does not name an IAM 403 denial "
            "of iam:GetRole on the ungranted role")
        caught = json.loads(refused["output"])
        assert caught.get("Error") == "Iam.IamException", (
            f"{level}: Catch output Error {caught.get('Error')!r}, expected 'Iam.IamException'")
        assert caught.get("Cause") == cause, (
            f"{level}: Catch output Cause differs from the reported cause")
        if level != "INFO":
            after = json.loads(refused["inspectionData"]["afterParameters"])
            assert after == {"RoleName": stranger}, (
                f"{level}: afterParameters {after!r}, expected the refused RoleName only")
        else:
            assert "inspectionData" not in refused, (
                f"INFO returned inspectionData {refused.get('inspectionData')!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
