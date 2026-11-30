"""trust-policy-principal-of-deleted-role-reads-back-as-unique-id."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trust-policy-principal-of-deleted-role-reads-back-as-unique-id"
GROUP = "trust_policies"
SERVICES = ["iam"]

#: A delete reaches every read within seconds; the bound only stops a hung poll.
_PROPAGATE_S = 30.0
_LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _principal(iam, role: str):
    return iam.get_role(RoleName=role)["Role"]["AssumeRolePolicyDocument"]["Statement"][0][
        "Principal"
    ]["AWS"]


def _create_role_naming_principal(iam, role: str, trust: str, principal_arn: str):
    """CreateRole, retrying while the named principal ARN has not yet propagated to IAM."""
    transient = ("MalformedPolicyDocument", f'Invalid principal in policy: "AWS":"{principal_arn}"')
    for attempt in range(10):
        try:
            return iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust)
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err["Message"]) != transient or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A trust policy naming a role by ARN stores its unique id: while the role exists GetRole shows
    the ARN, after it is deleted GetRole shows the role's RoleId, and recreating a role at the same
    ARN relinks the stored principal back to that ARN.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html
    """
    iam = ctx.client("iam")
    trusted = ctx.unique_name("sim2real-behav-trusted-")
    truster = ctx.unique_name("sim2real-behav-truster-")

    made = iam.create_role(RoleName=trusted, AssumeRolePolicyDocument=json.dumps(_LAMBDA_TRUST))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=trusted), "NoSuchEntity"))
    trusted_arn, trusted_id = made["Role"]["Arn"], made["Role"]["RoleId"]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": trusted_arn}, "Action": "sts:AssumeRole"}],
    }
    _create_role_naming_principal(iam, truster, json.dumps(trust), trusted_arn)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=truster), "NoSuchEntity"))
    shown = _principal(iam, truster)
    assert shown == trusted_arn, f"while the trusted role exists GetRole shows its ARN, got {shown!r}"

    iam.delete_role(RoleName=trusted)
    deadline = time.monotonic() + _PROPAGATE_S
    while (shown := _principal(iam, truster)) == trusted_arn and time.monotonic() < deadline:
        time.sleep(2.0)
    assert shown == trusted_id, (
        f"after deleting the trusted role the principal must read back as its RoleId "
        f"{trusted_id!r}, got {shown!r}"
    )

    recreated = iam.create_role(RoleName=trusted, AssumeRolePolicyDocument=json.dumps(_LAMBDA_TRUST))
    assert recreated["Role"]["RoleId"] != trusted_id, "a recreated role gets a new RoleId"
    deadline = time.monotonic() + _PROPAGATE_S
    while (shown := _principal(iam, truster)) == trusted_id and time.monotonic() < deadline:
        time.sleep(2.0)
    assert shown == trusted_arn, (
        f"a role recreated at the same ARN relinks the stored principal back to that ARN, got {shown!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
