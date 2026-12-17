"""space-data-access-lifetime-outside-900-to-3600-seconds-is-rejected."""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "space-data-access-lifetime-outside-900-to-3600-seconds-is-rejected"
GROUP = "spaces"
SERVICES = ["cloudwatchomni"]

_ACTIONS = [{"actions": ["cloudwatch:GetMetricData"]}]


def _undo(fn, *gone: str):
    """Cleanup that calls ``fn()`` and raises on anything but the resource's own not-found codes."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _rejected(fn) -> tuple[str, str]:
    """The (code, message) AWS answers ``fn()`` with; raises if the call is accepted."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, returning members {sorted(answer)!r}")


def _role_document(account: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "cloudwatch.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity", "sts:SetContext"],
            "Condition": {"StringEquals": {"aws:SourceAccount": account}},
        }],
    })


def _own_space(ctx, cwo) -> str:
    """Domain, data access role, space and a READ grant for the caller; returns the space id."""
    iam = ctx.client("iam")
    domain_id = cwo.create_domain(
        name=ctx.unique_name("sim2real-behav-cwo-ttl-"), identityProviders=["IAM"]
    )["domain"]["domainId"]
    ctx.on_cleanup(_undo(lambda: cwo.delete_domain(domainId=domain_id), "ResourceNotFoundException"))

    role = ctx.unique_name("sim2real-behav-cwo-ttl-role-")
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=_role_document(ctx.account),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read-metric-data", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "cloudwatch:GetMetricData", "Resource": "*"}],
    }))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-metric-data"),
                         "NoSuchEntity"))

    space_id = cwo.create_space(
        name=ctx.unique_name("sim2real-behav-cwo-ttl-space-"), domainId=domain_id,
        dataAccessRoleArn=f"arn:aws:iam::{ctx.account}:role/{role}",
    )["space"]["spaceId"]
    ctx.on_cleanup(_undo(lambda: cwo.delete_space(spaceId=space_id),
                         "ResourceNotFoundException", "AccessDeniedException"))

    caller = ctx.client("sts").get_caller_identity()["Arn"]
    if ":assumed-role/" in caller:
        name = caller.split(":assumed-role/", 1)[1].split("/", 1)[0]
        who = {"principalType": "IAM_ROLE", "principalId": f"arn:aws:iam::{ctx.account}:role/{name}"}
    else:
        who = {"principalType": "IAM_USER", "principalId": caller}
    grant_id = cwo.create_access_grant(
        domainId=domain_id, spaceId=space_id, name=ctx.unique_name("sim2real-behav-cwo-ttl-grant-"),
        principal=who, permission="READ",
    )["accessGrant"]["grantId"]
    ctx.on_cleanup(_undo(lambda: cwo.delete_access_grant(grantId=grant_id), "ResourceNotFoundException"))
    return space_id


def _issue(ctx, cwo, space_id: str, seconds: int) -> tuple[dict, datetime]:
    """GetSpaceDataAccess for ``seconds``, retried a few times while the new role becomes assumable;
    returns the credentials and the time the accepted attempt was sent."""
    for attempt in range(10):
        try:
            sent_at = datetime.now(timezone.utc)
            return cwo.get_space_data_access(
                spaceId=space_id, targetScopes=_ACTIONS, durationSeconds=seconds
            )["credentials"], sent_at
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDeniedException", "ValidationException") \
                    or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 24, max(ctx.time_left() / 10, 1)))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "resource:account-singleton:cloudwatch-domain")
def run(ctx) -> None:
    """GetSpaceDataAccess refuses a credential lifetime of 899 or 3601 seconds with a
    ValidationException, while 900 and 3600 seconds are accepted and expire within a minute of
    that many seconds after issue.
    """
    # The SDK would stop 899 locally; the service's own answer is what is graded.
    cwo = ctx.client("cloudwatchomni", config=Config(parameter_validation=False))
    space_id = _own_space(ctx, cwo)

    for seconds in (900, 3600):
        creds, issued_at = _issue(ctx, cwo, space_id, seconds)
        lifetime = (creds["expiration"] - issued_at).total_seconds()
        assert abs(lifetime - seconds) <= 60, f"a {seconds} s request expires {lifetime:.0f} s after issue"
        assert creds.get("sessionToken"), f"the accepted {seconds} s request returned no session token"

    bounds = {899: "greater than or equal to 900", 3601: "less than or equal to 3600"}
    for seconds, bound in bounds.items():
        got = _rejected(lambda s=seconds: cwo.get_space_data_access(
            spaceId=space_id, targetScopes=_ACTIONS, durationSeconds=s))
        want = ("ValidationException", "1 validation error detected: Value at 'durationSeconds' "
                f"failed to satisfy constraint: Member must have value {bound}")
        assert got == want, f"durationSeconds={seconds} gave {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
