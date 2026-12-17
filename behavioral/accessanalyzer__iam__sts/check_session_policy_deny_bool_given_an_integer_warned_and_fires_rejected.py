"""session-policy-deny-bool-given-an-integer-warned-and-fires-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "session-policy-deny-bool-given-an-integer-warned-and-fires-rejected"
GROUP = "overly_permissive"
SERVICES = ["accessanalyzer", "iam", "sts"]

# Codes a freshly created role or freshly minted session answers while IAM settles.
_UNSETTLED = {"AccessDenied", "InvalidClientTokenId"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call) -> tuple[str, str]:
    """``(code, message)`` of the refusal; a call that succeeds fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    got.pop("ResponseMetadata", None)
    raise AssertionError(f"the call should have been refused, yet it returned {sorted(got)!r}")


def _denial(call) -> tuple[str, str]:
    """``(code, message)`` of a refusal, the message cut before the authorization-details pointer.

    The pointer names a per-request id, so only its form is checked: the id twice, the same.
    """
    code, message = _refused(call)
    head, _, pointer = message.partition(". Go to ")
    if pointer:
        auth_id = pointer.rsplit(" ", 1)[-1]
        assert auth_id.isalnum() and pointer.endswith(
            f"/authorization-details/{auth_id} for complete details, or call the "
            f"GetRequestAuthorizationDetails API with the following authorization id: {auth_id}"
        ), f"the denial's authorization-details pointer has an unexpected form: {pointer!r}"
    return code, head


def _after_iam_settles(call, label: str):
    """``call()`` retried with backoff, at most ten times, while new IAM state propagates."""
    delay = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _UNSETTLED or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError(f"{label} did not succeed within ten attempts")


def _findings(aa, document: dict) -> list[tuple[str, str, str]]:
    """Every ValidatePolicy finding for an identity policy, as (type, issue code, details)."""
    out = []
    pages = aa.get_paginator("validate_policy").paginate(
        policyType="IDENTITY_POLICY", policyDocument=json.dumps(document))
    for page in pages:
        out += [(f["findingType"], f["issueCode"], f["findingDetails"]) for f in page["findings"]]
    return out


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Deny whose Bool value is the integer 7 draws Access Analyzer's TYPE_MISMATCH_BOOLEAN
    warning, and in a session policy it fires on a key whose value is false (explicit-deny
    AccessDenied), while the same Deny with "true" stays inert and the session reads its role.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-reference-policy-checks.html
    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html
    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html#policies_session
    """
    aa = ctx.client("accessanalyzer")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    role = ctx.unique_name("sim2real-xsvc-boolint-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read-self", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "iam:GetRole", "Resource": role_arn}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-self"), "NoSuchEntity"))

    def guarded(value) -> dict:
        """Allow GetRole, but Deny it when aws:ViaAWSService matches ``value``."""
        return {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "iam:GetRole", "Resource": role_arn},
            {"Effect": "Deny", "Action": "iam:GetRole", "Resource": role_arn,
             "Condition": {"Bool": {"aws:ViaAWSService": value}}}]}

    inert = guarded("true")
    numeric = guarded(7)

    warned = _findings(aa, numeric)
    assert warned == [(
        "WARNING", "TYPE_MISMATCH_BOOLEAN",
        "Add a valid Boolean value (true or false) for the condition operator Bool.",
    )], f"a Bool condition given an integer should draw only the Boolean type warning; got {warned!r}"
    clean = _findings(aa, inert)
    assert clean == [], f"the same Deny with the Boolean true should validate clean; got {clean!r}"

    def as_session(name: str, policy: dict):
        """An IAM client signing as a session of the role narrowed by ``policy``."""
        out = _after_iam_settles(
            lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=name,
                                    Policy=json.dumps(policy), DurationSeconds=900),
            f"AssumeRole as {name}")
        assumed = out["AssumedRoleUser"]["Arn"]
        assert assumed == f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{name}", (
            f"the session should be the role's session {name!r}; got one ending "
            f"{assumed.rsplit('/', 1)[-1]!r}")
        c = out["Credentials"]
        client = ctx.client("iam", creds={"aws_access_key_id": c["AccessKeyId"],
                                          "aws_secret_access_key": c["SecretAccessKey"],
                                          "aws_session_token": c["SessionToken"]})
        return client, assumed

    inert_iam, _ = as_session("deny-if-true", inert)
    seen = _after_iam_settles(lambda: inert_iam.get_role(RoleName=role),
                              "GetRole beside a Deny on true")["Role"]["Arn"]
    assert seen == role_arn, f"a Deny on true should not fire on a direct call; read {seen!r}"

    # STS accepts the integer; IAM then evaluates it the way it evaluates "false".
    numeric_iam, numeric_session = as_session("deny-if-seven", numeric)
    denied = _denial(lambda: numeric_iam.get_role(RoleName=role))
    assert denied == (
        "AccessDenied",
        f"User: {numeric_session} is not authorized to perform: iam:GetRole on resource: "
        f"role {role} with an explicit deny in a session policy",
    ), f"a Deny whose Bool value is an integer should fire on a false key; got {denied!r}"

    again = inert_iam.get_role(RoleName=role)["Role"]["RoleName"]
    assert again == role, f"the control session should still read its role; read {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
