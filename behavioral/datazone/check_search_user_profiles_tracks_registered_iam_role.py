"""search-user-profiles-tracks-registered-iam-role."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'search-user-profiles-tracks-registered-iam-role'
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


def _iam_profiles(dz, domain_id: str, text: str | None = None) -> list:
    """Every IAM user profile the domain's user search returns, across pages, for ``text``."""
    items, token = [], None
    while True:
        kw = {"nextToken": token} if token else {}
        if text is not None:
            kw["searchText"] = text
        page = dz.search_user_profiles(
            domainIdentifier=domain_id, userType="DATAZONE_IAM_USER", maxResults=50, **kw
        )
        items.extend(page["items"])
        token = page.get("nextToken")
        if not token:
            return items


def _poll_entry(ctx, dz, domain_id: str, profile_id: str, status: str,
                text: str | None = None) -> dict:
    """Poll the user search (filtered by ``text`` when given) until it lists the profile with ``status``."""
    deadline = time.monotonic() + _wait_s(ctx, 240.0, 120.0)
    while True:
        hits = [p for p in _iam_profiles(dz, domain_id, text) if p.get("id") == profile_id]
        if len(hits) == 1 and hits[0].get("status") == status:
            return hits[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"user search never listed the profile as {status!r}: {hits!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An IAM role registered as a user profile appears in the domain's IAM user search, unfiltered
    and searched for by role name, with its role ARN, and the search follows its deactivation.

    Reference: https://docs.aws.amazon.com/datazone/latest/APIReference/API_SearchUserProfiles.html
    """
    dz = ctx.client("datazone")
    iam = ctx.client("iam")
    member_name, member_arn = _member_role(ctx, iam)
    domain_id = _create_domain(ctx, dz, iam)
    assert _DOMAIN_ID.match(domain_id), "CreateDomain returned an id off the dzd- shape"

    created = dz.create_user_profile(
        domainIdentifier=domain_id, userIdentifier=member_arn, userType="IAM_ROLE"
    )
    profile_id = created["id"]
    assert _PROFILE_ID.match(profile_id), "CreateUserProfile returned an id off the profile id shape"
    assert (created["type"], created["status"]) == ("IAM", "ACTIVATED"), (
        f"CreateUserProfile answered type/status {created['type']!r}/{created['status']!r}"
    )

    entry = _poll_entry(ctx, dz, domain_id, profile_id, "ACTIVATED")
    assert (entry["type"], entry["details"]["iam"]["arn"]) == ("IAM", member_arn), (
        f"the search entry does not describe the registered role: {entry!r}"
    )
    by_name = _poll_entry(ctx, dz, domain_id, profile_id, "ACTIVATED", member_name)
    assert by_name["details"]["iam"]["arn"] == member_arn, (
        f"searching for the role name lists the profile without its role ARN: {by_name!r}"
    )

    updated = dz.update_user_profile(
        domainIdentifier=domain_id, userIdentifier=profile_id, status="DEACTIVATED"
    )
    assert updated["status"] == "DEACTIVATED", f"UpdateUserProfile answered {updated['status']!r}"
    entry = _poll_entry(ctx, dz, domain_id, profile_id, "DEACTIVATED")
    assert entry["details"]["iam"]["arn"] == member_arn, (
        f"the deactivated entry lost its role ARN: {entry!r}"
    )
    read = dz.get_user_profile(domainIdentifier=domain_id, userIdentifier=profile_id)
    assert (read["id"], read["status"]) == (profile_id, "DEACTIVATED"), (
        f"GetUserProfile disagrees with the search: id matches {read['id'] == profile_id}, "
        f"status {read['status']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
