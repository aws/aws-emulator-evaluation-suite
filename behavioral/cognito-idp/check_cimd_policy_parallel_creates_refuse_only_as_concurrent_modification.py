"""cimd-policy-parallel-creates-refuse-only-as-concurrent-modification."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cimd-policy-parallel-creates-refuse-only-as-concurrent-modification"
GROUP = "concurrency"
SERVICES = ["cognito-idp"]

_RACERS = 5
_LOSER_CODE = "ConcurrentModificationException"
_LOSER_MESSAGE = "Only one request to update this CIMD policy can be processed at a time."


def _remove_pool(cidp, pool_id: str) -> None:
    try:
        cidp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _policy_request(pool_id: str, app_id: str, slot: int) -> dict:
    return {
        "UserPoolId": pool_id,
        "ClientId": app_id,
        "PolicyName": f"racer-{slot}",
        "URLPatterns": [f"https://apps.example.com/racer{slot}/*/client.json"],
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Simultaneous metadata document policy creates on one app client either succeed or are
    refused as a concurrent modification that stores nothing, and each refused create succeeds
    when sent again on its own.
    """
    cidp = ctx.client("cognito-idp")
    pool_id = cidp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-cidp-race-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": "true"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda: _remove_pool(cidp, pool_id))
    assert pool_id.startswith(f"{ctx.region}_"), f"user pool id has an unexpected shape: {len(pool_id)} chars"

    app_id = cidp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="racing-app",
        AllowedOAuthFlowsUserPoolClient=True,
        AllowedOAuthFlows=["code"],
        AllowedOAuthScopes=["openid"],
        CallbackURLs=["https://example.com"],
        SupportedIdentityProviders=["COGNITO"],
    )["UserPoolClient"]["ClientId"]
    assert app_id.isalnum() and app_id == app_id.lower(), "app client id is not lowercase alphanumeric"

    def attempt(slot: int):
        try:
            made = cidp.create_cimd_policy(**_policy_request(pool_id, app_id, slot))
            return slot, made["CIMDPolicy"]["CIMDPolicyId"], None
        except ClientError as exc:
            return slot, None, (exc.response["Error"]["Code"], exc.response["Error"]["Message"])

    with ThreadPoolExecutor(max_workers=_RACERS) as racers:
        outcomes = list(racers.map(attempt, range(_RACERS)))

    winners = {slot: pid for slot, pid, err in outcomes if err is None}
    losers = {slot: err for slot, pid, err in outcomes if err is not None}
    assert winners, f"none of {_RACERS} simultaneous creates succeeded; refusals: {sorted(set(losers.values()))!r}"
    for slot, pid in winners.items():
        assert len(pid) <= 64 and pid.isalnum() and pid == pid.lower(), (
            f"racer {slot} got a policy id of {len(pid)} chars outside the lowercase alphanumeric form"
        )
    for slot, (code, message) in losers.items():
        assert code == _LOSER_CODE, f"racer {slot} was refused with {code!r}, expected {_LOSER_CODE!r}"
        assert message == _LOSER_MESSAGE, f"racer {slot} was refused with message {message!r}"

    listed = cidp.list_cimd_policies(UserPoolId=pool_id, MaxResults=10)["CIMDPolicies"]
    listed_names = {p["CIMDPolicyId"]: p["PolicyName"] for p in listed}
    expected = {pid: f"racer-{slot}" for slot, pid in winners.items()}
    assert listed_names == expected, (
        f"after the burst the pool lists {sorted(listed_names.values())}, "
        f"expected only the {len(winners)} successful creates {sorted(expected.values())}"
    )

    for slot in sorted(losers):
        retried = cidp.create_cimd_policy(**_policy_request(pool_id, app_id, slot))["CIMDPolicy"]
        assert retried["PolicyName"] == f"racer-{slot}", (
            f"re-sent create for racer {slot} returned policy name {retried['PolicyName']!r}"
        )
        expected[retried["CIMDPolicyId"]] = f"racer-{slot}"

    final = cidp.list_cimd_policies(UserPoolId=pool_id, MaxResults=10)["CIMDPolicies"]
    final_names = {p["CIMDPolicyId"]: p["PolicyName"] for p in final}
    assert final_names == expected, (
        f"after re-sending the refused creates the pool lists {sorted(final_names.values())}, "
        f"expected all {_RACERS}: {sorted(expected.values())}"
    )
    for pid, name in expected.items():
        described = cidp.describe_cimd_policy(UserPoolId=pool_id, CIMDPolicyId=pid)["CIMDPolicy"]
        slot = name.split("-")[1]
        assert described["ClientId"] == app_id and described["URLPatterns"] == [
            f"https://apps.example.com/racer{slot}/*/client.json"
        ], f"policy {name!r} describes with client match {described['ClientId'] == app_id} and patterns {described['URLPatterns']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
