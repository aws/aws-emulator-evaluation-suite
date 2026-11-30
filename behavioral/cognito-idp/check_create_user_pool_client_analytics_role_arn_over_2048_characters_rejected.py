"""create-user-pool-client-analytics-role-arn-over-2048-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-user-pool-client-analytics-role-arn-over-2048-characters-rejected"
GROUP = "validation"
SERVICES = ["cognito-idp"]

_ARN_MAX = 2048


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_pool(idp, pool_id):
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _role_arn(account, length):
    """A syntactically valid role ARN in ``account`` padded by its path to exactly ``length``."""
    head, tail = f"arn:aws:iam::{account}:role/", "/analytics"
    return head + "p" * (length - len(head) - len(tail)) + tail


def _client_names(idp, pool_id):
    names, token = [], None
    while True:
        page = idp.list_user_pool_clients(
            UserPoolId=pool_id, MaxResults=60, **({"NextToken": token} if token else {})
        )
        names += [c["ClientName"] for c in page["UserPoolClients"]]
        token = page.get("NextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateUserPoolClient stores a 2048-character analytics RoleArn and refuses 2049 characters.

    The refused request creates no client; the at-limit client keeps the ARN unchanged.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-analytics-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda pid=pool_id: _drop_pool(idp, pid))

    kept = ctx.unique_name("sim2real-analytics-kept-")
    refused = ctx.unique_name("sim2real-analytics-over-")
    project = "0123456789abcdef0123456789abcdef"
    external = ctx.unique_name("sim2real-ext-")

    at_limit = _role_arn(ctx.account, _ARN_MAX)
    made = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=kept,
        AnalyticsConfiguration={"ApplicationId": project, "RoleArn": at_limit,
                                "ExternalId": external},
    )["UserPoolClient"]
    stored = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=made["ClientId"])[
        "UserPoolClient"]["AnalyticsConfiguration"]
    assert (stored["RoleArn"], stored["ApplicationId"], stored["ExternalId"]) == (
        at_limit, project, external), (
        f"the stored analytics role ARN has {len(stored['RoleArn'])} characters, expected "
        f"{len(at_limit)}; application {stored['ApplicationId']!r}, external id matches: "
        f"{stored['ExternalId'] == external}"
    )

    over_limit = _role_arn(ctx.account, _ARN_MAX + 1)
    got = _refusal(lambda: idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=refused,
        AnalyticsConfiguration={"ApplicationId": project, "RoleArn": over_limit,
                                "ExternalId": external},
    ))
    want = (
        "InvalidParameterException",
        f"1 validation error detected: Value '{over_limit}' at 'analyticsConfiguration.roleArn' "
        "failed to satisfy constraint: Member must have length less than or equal to 2048",
    )
    assert got == want, f"a {len(over_limit)}-character RoleArn gave {got!r}, expected {want!r}"

    listed = _client_names(idp, pool_id)
    assert listed == [kept], f"the pool lists clients {listed!r}, expected only {[kept]!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
