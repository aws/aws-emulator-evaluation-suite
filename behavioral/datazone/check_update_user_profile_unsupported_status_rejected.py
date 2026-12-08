"""update-user-profile-unsupported-status-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'update-user-profile-unsupported-status-rejected'
GROUP = 'user-profiles'
SERVICES = ['datazone', 'iam']

_DATAZONE_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "datazone.amazonaws.com"},
        "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetContext"],
    }],
}
_GONE_DOMAIN = ("ResourceNotFoundException", "AccessDeniedException")
_DOMAIN_ID = re.compile(r"^dzd[-_][a-zA-Z0-9_-]{1,36}$")
_PROFILE_ID = re.compile(
    r"^([0-9a-f]{10}-|)[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}$"
)


def _wait_s(ctx, cap_s: float, reserve_s: float = 60.0) -> float:
    """A wait bound: at most ``cap_s``, inside what the runner leaves, never under 20 s."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(20.0, min(cap_s, left - reserve_s))


def _delete_role(iam, name: str) -> None:
    try:
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _domain_gone(dz, domain_id: str) -> bool:
    try:
        status = dz.get_domain(identifier=domain_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] in _GONE_DOMAIN:
            return True
        raise
    return status == "DELETED"


def _delete_domain(dz, domain_id: str, budget_s: float) -> None:
    """Delete the domain with everything in it, then wait until reads no longer find it."""
    try:
        dz.delete_domain(identifier=domain_id, skipDeletionCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        if _domain_gone(dz, domain_id):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"domain still readable {budget_s:.0f}s after DeleteDomain")
        time.sleep(2)


def _create_domain(ctx, dz, iam) -> str:
    role = ctx.unique_name("sim2real-behav-dzup-exec-")
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_DATAZONE_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, role))
    name = ctx.unique_name("sim2real-behav-dzup-dom-")
    # A new execution role is refused until IAM propagates it to the service.
    for attempt in range(8):
        try:
            domain_id = dz.create_domain(
                name=name, domainExecutionRole=arn, tags={"sim2real": CHECK}
            )["id"]
            break
        except ClientError as exc:
            if attempt == 7 or exc.response["Error"]["Code"] not in (
                "ValidationException", "AccessDeniedException"
            ):
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda: _delete_domain(dz, domain_id, _wait_s(ctx, 600.0, 10.0)))
    deadline = time.monotonic() + _wait_s(ctx, 300.0)
    while True:
        status = dz.get_domain(identifier=domain_id)["status"]
        if status == "AVAILABLE":
            return domain_id
        assert status == "CREATING", f"domain reached {status!r} instead of AVAILABLE"
        if time.monotonic() > deadline:
            raise AssertionError("domain still CREATING when the wait ran out")
        time.sleep(2)




_MEMBER_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::{account}:root"},
                   "Action": "sts:AssumeRole"}],
}


def _member_role(ctx, iam) -> tuple[str, str]:
    """A role of the check's own, trusted only by this account, to register as a user."""
    name = ctx.unique_name("sim2real-behav-dzup-member-")
    trust = json.loads(json.dumps(_MEMBER_TRUST).replace("{account}", ctx.account))
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, name))
    return name, arn



def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Setting an IAM role user profile to ASSIGNED is refused and leaves the profile as it was,
    while its legal neighbour DEACTIVATED is accepted.

    Reference: https://docs.aws.amazon.com/datazone/latest/APIReference/API_UpdateUserProfile.html
    """
    dz = ctx.client("datazone")
    iam = ctx.client("iam")
    _, member_arn = _member_role(ctx, iam)
    domain_id = _create_domain(ctx, dz, iam)
    assert _DOMAIN_ID.match(domain_id), "CreateDomain returned an id off the dzd- shape"
    profile_id = dz.create_user_profile(
        domainIdentifier=domain_id, userIdentifier=member_arn, userType="IAM_ROLE"
    )["id"]
    assert _PROFILE_ID.match(profile_id), "CreateUserProfile returned an id off the profile id shape"

    got = _error(lambda: dz.update_user_profile(
        domainIdentifier=domain_id, userIdentifier=profile_id, status="ASSIGNED"
    ))
    code, message = got
    # The message names the profile and domain ids; grade its template around them.
    assert code == "ValidationException", f"ASSIGNED was refused with {got!r}"
    assert message.startswith("Error while updating user profile '") and message.endswith(
        "' due to invalid status update"
    ), f"ASSIGNED was refused with {got!r}"
    read = dz.get_user_profile(domainIdentifier=domain_id, userIdentifier=profile_id)
    assert (read["status"], read["details"]["iam"]["arn"]) == ("ACTIVATED", member_arn), (
        f"the refused update changed the profile: status {read['status']!r}"
    )

    updated = dz.update_user_profile(
        domainIdentifier=domain_id, userIdentifier=profile_id, status="DEACTIVATED"
    )
    assert updated["status"] == "DEACTIVATED", f"DEACTIVATED answered {updated['status']!r}"
    read = dz.get_user_profile(domainIdentifier=domain_id, userIdentifier=profile_id)
    assert read["status"] == "DEACTIVATED", f"GetUserProfile then reads {read['status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
