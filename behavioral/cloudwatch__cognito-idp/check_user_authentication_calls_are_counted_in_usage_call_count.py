"""user-authentication-calls-are-counted-in-usage-call-count."""
from __future__ import annotations

import datetime
import time

from behavioral_harness import tags

CHECK = "user-authentication-calls-are-counted-in-usage-call-count"
GROUP = "metric-emission"
SERVICES = ["cloudwatch", "cognito-idp"]

PASSWORD = "Sup3r-Secret-Passw0rd!"
_METRIC_WAIT_S = 540.0
_SIGN_INS = 3
_USAGE_DIMENSIONS = [
    {"Name": "Service", "Value": "Cognito User Pool"},
    {"Name": "Type", "Value": "API"},
    {"Name": "Resource", "Value": "UserAuthentication"},
    {"Name": "Class", "Value": "None"},
]


@tags("axis:happy-path", "cap:c2", "concern:metrics", "plane:control")
def run(ctx) -> None:
    """Sign-ins are counted in the account-level AWS/Usage CallCount metric of the Cognito user
    pool UserAuthentication category, alongside the pool's own SignInSuccesses."""
    cog, cw = ctx.client("cognito-idp"), ctx.client("cloudwatch")
    since = datetime.datetime.now(datetime.timezone.utc)
    pool_id = cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-obs-cip-usage-"),
        UserPoolTags={"sim2real:managed": "true", "sim2real:prefix": "sim2real-obs"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda _p=pool_id: cog.delete_user_pool(UserPoolId=_p))
    client_id = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-obs-cip-client-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(lambda _p=pool_id, _c=client_id: cog.delete_user_pool_client(UserPoolId=_p, ClientId=_c))
    username = ctx.unique_name("sim2real-obs-cip-user-")
    cog.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(lambda _p=pool_id, _u=username: cog.admin_delete_user(UserPoolId=_p, Username=_u))
    cog.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=PASSWORD, Permanent=True)
    for _ in range(_SIGN_INS):
        cog.initiate_auth(ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
                          AuthParameters={"USERNAME": username, "PASSWORD": PASSWORD})

    control = _poll_until(
        lambda: _datapoints(cw, "SignInSuccesses", [("UserPool", pool_id), ("UserPoolClient", client_id)], since),
        lambda r: r is not None and r[1] >= _SIGN_INS, timeout_s=_METRIC_WAIT_S, interval_s=15.0,
        description="SignInSuccesses for the client")
    assert control == (float(_SIGN_INS), float(_SIGN_INS)), f"SignInSuccesses (Sum, SampleCount) is {control!r}"

    total = _poll_until(
        lambda: _usage_call_count_sum(cw, since),
        lambda t: t >= _SIGN_INS, timeout_s=_METRIC_WAIT_S, interval_s=15.0,
        description="AWS/Usage CallCount for Cognito User Pool UserAuthentication")
    assert total >= _SIGN_INS, f"UserAuthentication CallCount Sum is {total!r}, expected at least {_SIGN_INS}"


def _datapoints(cw, metric: str, dims: list[tuple[str, str]], since) -> tuple[float, float] | None:
    """(Sum, SampleCount) of ``metric`` over the window since ``since``, or None with no datapoint."""
    now = datetime.datetime.now(datetime.timezone.utc)
    resp = cw.get_metric_statistics(
        Namespace="AWS/Cognito", MetricName=metric,
        Dimensions=[{"Name": k, "Value": v} for k, v in dims],
        StartTime=since - datetime.timedelta(minutes=5), EndTime=now + datetime.timedelta(minutes=5),
        Period=3600, Statistics=["Sum", "SampleCount"])
    points = resp["Datapoints"]
    if not points:
        return None
    return sum(p["Sum"] for p in points), sum(p["SampleCount"] for p in points)


def _usage_call_count_sum(cw, since) -> float:
    """Sum of AWS/Usage CallCount for the Cognito User Pool UserAuthentication category since ``since``.

    Queried directly by its documented dimensions rather than discovered through list_metrics,
    which can omit a metric long after it already has datapoints."""
    now = datetime.datetime.now(datetime.timezone.utc)
    stats = cw.get_metric_statistics(
        Namespace="AWS/Usage", MetricName="CallCount", Dimensions=_USAGE_DIMENSIONS,
        StartTime=since - datetime.timedelta(minutes=5), EndTime=now + datetime.timedelta(minutes=5),
        Period=3600, Statistics=["Sum"])["Datapoints"]
    return sum(p["Sum"] for p in stats)


def _poll_until(probe, predicate, *, timeout_s, interval_s, description):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
