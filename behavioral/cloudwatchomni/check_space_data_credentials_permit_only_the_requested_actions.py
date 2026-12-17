"""space-data-credentials-permit-only-the-requested-actions."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "space-data-credentials-permit-only-the-requested-actions"
GROUP = "spaces"
SERVICES = ["cloudwatchomni"]


def _space_trust(account: str) -> str:
    """The trust a space's data access role carries: the service, for this account only."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "cloudwatch.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity", "sts:SetContext"],
            "Condition": {"StringEquals": {"aws:SourceAccount": account}},
        }],
    })


# The role itself may read metric data and list metrics; only the request narrows it.
_ROLE_PERMISSIONS = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["cloudwatch:GetMetricData", "cloudwatch:ListMetrics"],
        "Resource": "*",
    }],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn()`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be denied, but it succeeded: {sorted(result)!r}")


def _space_with_role(ctx, cwo, iam) -> tuple[str, str]:
    """A domain, a data access role and a space of this check's own: (space id, role name)."""
    domain = cwo.create_domain(
        name=ctx.unique_name("sim2real-behav-cwo-sda-"), identityProviders=["IAM"]
    )["domain"]
    ctx.on_cleanup(_teardown(lambda d=domain["domainId"]: cwo.delete_domain(domainId=d),
                             "ResourceNotFoundException"))
    role = ctx.unique_name("sim2real-behav-cwo-sda-role-")
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=_space_trust(ctx.account),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="metric-reads", PolicyDocument=_ROLE_PERMISSIONS)
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="metric-reads"),
                             "NoSuchEntity"))
    role_arn = f"arn:aws:iam::{ctx.account}:role/{role}"
    space = cwo.create_space(
        name=ctx.unique_name("sim2real-behav-cwo-sda-space-"), domainId=domain["domainId"],
        dataAccessRoleArn=role_arn,
    )["space"]
    ctx.on_cleanup(_teardown(lambda s=space["spaceId"]: cwo.delete_space(spaceId=s),
                             "ResourceNotFoundException", "AccessDeniedException"))
    _grant_caller_read(ctx, cwo, domain["domainId"], space["spaceId"])
    return space["spaceId"], role


def _grant_caller_read(ctx, cwo, domain_id: str, space_id: str) -> None:
    """A READ access grant in the space for whoever signs this check's requests."""
    arn = ctx.client("sts").get_caller_identity()["Arn"]
    if ":assumed-role/" in arn:
        role_name = arn.split(":assumed-role/", 1)[1].split("/", 1)[0]
        principal = {"principalType": "IAM_ROLE",
                     "principalId": f"arn:aws:iam::{ctx.account}:role/{role_name}"}
    else:
        principal = {"principalType": "IAM_USER", "principalId": arn}
    grant = cwo.create_access_grant(
        domainId=domain_id, spaceId=space_id, name=ctx.unique_name("sim2real-behav-cwo-sda-grant-"),
        principal=principal, permission="READ",
    )["accessGrant"]
    ctx.on_cleanup(_teardown(lambda g=grant["grantId"]: cwo.delete_access_grant(grantId=g),
                             "ResourceNotFoundException"))


# What a role or grant created moments ago answers until the service sees it: (code, message start).
_PROPAGATING = (
    ("ValidationException", "Unable to assume the data access role for this space."),
    ("AccessDeniedException", "Authorization failed"),
)


def _data_access(ctx, cwo, space_id: str, actions: list[str]) -> dict:
    """GetSpaceDataAccess, retried a bounded number of times while the new role propagates."""
    for attempt in range(10):
        try:
            return cwo.get_space_data_access(
                spaceId=space_id, targetScopes=[{"actions": actions}], durationSeconds=900,
            )["credentials"]
        except ClientError as exc:
            err = exc.response["Error"]
            settling = any(err["Code"] == code and err.get("Message", "").startswith(start)
                           for code, start in _PROPAGATING)
            if not settling or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 24, max(ctx.time_left() / 10, 1)))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "plane:data", "dp:api",
      "resource:account-singleton:cloudwatch-domain")
def run(ctx) -> None:
    """Credentials from GetSpaceDataAccess act as the space's data access role and allow only the
    actions requested: GetMetricData succeeds while ListMetrics, which the role allows, is denied.
    """
    cwo = ctx.client("cloudwatchomni")
    iam = ctx.client("iam")
    space_id, role = _space_with_role(ctx, cwo, iam)

    creds = _data_access(ctx, cwo, space_id, ["cloudwatch:GetMetricData"])
    for key in ("accessKeyId", "secretAccessKey", "sessionToken"):
        assert creds.get(key), f"credentials lack a non-empty {key}"
    session = {
        "aws_access_key_id": creds["accessKeyId"],
        "aws_secret_access_key": creds["secretAccessKey"],
        "aws_session_token": creds["sessionToken"],
    }

    caller = ctx.client("sts", creds=session).get_caller_identity()
    expected_prefix = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/"
    assert caller["Arn"].startswith(expected_prefix), (
        f"the credentials do not act as the space's data access role; caller ARN has "
        f"{caller['Arn'].count('/')} path segments and starts with the expected prefix: "
        f"{caller['Arn'].startswith(expected_prefix)!r}"
    )

    scoped_cw = ctx.client("cloudwatch", creds=session)
    end = int(time.time())
    data = scoped_cw.get_metric_data(
        MetricDataQueries=[{"Id": "q1", "ReturnData": True, "MetricStat": {
            "Metric": {"Namespace": ctx.unique_name("Orders/"), "MetricName": "Latency"},
            "Period": 300, "Stat": "Average",
        }}],
        StartTime=end - 3600, EndTime=end,
    )
    results = [(r["Id"], r["StatusCode"], r["Values"]) for r in data["MetricDataResults"]]
    assert results == [("q1", "Complete", [])], (
        f"GetMetricData of a metric never written answered {results!r}, expected [('q1', 'Complete', [])]"
    )

    # The message names the session's own ARN between these two fixed parts.
    code, message = _refusal(lambda: scoped_cw.list_metrics(Namespace="AWS/EC2"))
    tail = (" is not authorized to perform: cloudwatch:ListMetrics because no session policy "
            "allows the cloudwatch:ListMetrics action")
    assert code == "AccessDenied", f"ListMetrics, which the request did not name, gave code {code!r}"
    assert message.startswith("User: ") and message.endswith(tail), (
        f"ListMetrics was refused with a message that is not the session-policy denial: "
        f"starts with 'User: ' {message.startswith('User: ')!r}, ends with the denial {message.endswith(tail)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
