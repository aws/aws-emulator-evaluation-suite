"""create-user-profile-for-absent-iam-role-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-user-profile-for-absent-iam-role-rejected'
GROUP = 'user-profiles'
SERVICES = ['datazone']

_TAG = {"sim2real": "datazone-user-profile-absent"}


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


def _new_role(ctx, iam, prefix: str, actions: list[str]) -> tuple[str, str]:
    name = ctx.unique_name(prefix)
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "datazone.amazonaws.com"},
                       "Action": actions}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": "datazone-user-profile-absent"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return name, arn


def _domain_gone(dz, domain_id: str, budget_s: float) -> None:
    """Delete the domain and wait until reads stop finding it, so its role outlives it."""
    dz.delete_domain(identifier=domain_id, skipDeletionCheck=True)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = dz.get_domain(identifier=domain_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] in ("ResourceNotFoundException", "AccessDeniedException"):
                return
            raise
        if status == "DELETED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"domain still {status!r} after {budget_s:.0f}s of deletion")
        time.sleep(2)


def _new_domain(ctx, dz, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-behav-dz-upa-")
    created = None
    for attempt in range(10):
        try:
            created = dz.create_domain(name=name, domainExecutionRole=role_arn, tags=_TAG)
            break
        except ClientError as exc:
            # the execution role created just before may not be assumable by the service yet
            if exc.response["Error"]["Code"] not in ("ValidationException", "AccessDeniedException") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    domain_id = created["id"]
    ctx.on_cleanup(_teardown(lambda d=domain_id: _domain_gone(dz, d, max(30.0, ctx.time_left() - 30)),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + max(60.0, ctx.time_left() - 120)
    while True:
        status = dz.get_domain(identifier=domain_id)["status"]
        if status == "AVAILABLE":
            return domain_id
        assert status != "CREATION_FAILED", f"domain creation ended in {status!r}"
        assert time.monotonic() < deadline, f"domain still {status!r} at the deadline"
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _profile_by_arn(dz, domain_id: str, role_arn: str) -> dict:
    """GetUserProfile for an IAM role, addressed by its ARN rather than a profile id."""
    return dz.get_user_profile(domainIdentifier=domain_id, userIdentifier=role_arn, type="IAM")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateUserProfile refuses an IAM role ARN in the caller's account that names no role and
    leaves no profile readable for it, while the same call for a role that exists succeeds.

    Reference: https://docs.aws.amazon.com/datazone/latest/APIReference/API_CreateUserProfile.html
    """
    iam = ctx.client("iam")
    dz = ctx.client("datazone")
    _, exec_arn = _new_role(ctx, iam, "sim2real-behav-dz-exec-",
                            ["sts:AssumeRole", "sts:TagSession", "sts:SetContext"])
    _, member_arn = _new_role(ctx, iam, "sim2real-behav-dz-member-", ["sts:AssumeRole"])
    domain_id = _new_domain(ctx, dz, exec_arn)
    assert re.match(r"^dzd[-_][a-zA-Z0-9_-]{1,36}$", domain_id), "CreateDomain returned an id off the dzd- shape"

    absent_name = ctx.unique_name("sim2real-behav-dz-absent-")
    absent_arn = f"arn:aws:iam::{ctx.account}:role/{absent_name}"
    code, message = _refusal(lambda: dz.create_user_profile(
        domainIdentifier=domain_id, userIdentifier=absent_arn, userType="IAM_ROLE"))
    # Between the role sentence and the closing quote AWS relays IAM's own error detail,
    # which carries that call's request id; the template around it is graded.
    head = f"Failed to validate IAM role with error: 'The role with name {absent_name} cannot be found."
    assert code == "AccessDeniedException", f"registering an absent role was refused with {code!r}"
    assert message.startswith(head) and message.endswith("'"), (
        f"registering an absent role was refused with {message.replace(absent_name, '<name>')!r}"
    )
    gone = _refusal(lambda: _profile_by_arn(dz, domain_id, absent_arn))
    assert gone == ("ResourceNotFoundException", "User profile not found"), (
        f"reading a profile for the absent role answered {gone!r}"
    )

    created = dz.create_user_profile(domainIdentifier=domain_id, userIdentifier=member_arn,
                                     userType="IAM_ROLE")
    assert re.match(
        r"^([0-9a-f]{10}-|)[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}$",
        created["id"],
    ), "CreateUserProfile returned an id off the profile id shape"
    assert created["status"] == "ACTIVATED", f"the existing role registered as {created['status']!r}"
    read = _profile_by_arn(dz, domain_id, member_arn)
    assert (read["id"], read["details"]["iam"]["arn"]) == (created["id"], member_arn), (
        "the same ARN-addressed read does not return the existing role's profile"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
