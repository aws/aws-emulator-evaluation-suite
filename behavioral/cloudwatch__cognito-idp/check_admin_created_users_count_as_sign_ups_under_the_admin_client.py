"""admin-created-users-count-as-sign-ups-under-the-admin-client."""
from __future__ import annotations

import datetime
import time

from behavioral_harness import tags

CHECK = "admin-created-users-count-as-sign-ups-under-the-admin-client"
GROUP = "metric-emission"
SERVICES = ["cloudwatch", "cognito-idp"]

PASSWORD = "Sup3r-Secret-Passw0rd!"
# Cognito metrics reach GetMetricStatistics a few minutes after the request.
_METRIC_WAIT_S = 540.0


# timing:real-time — metric: 30 s https://docs.aws.amazon.com/cognito/latest/developerguide/metrics-for-cognito-user-pools.html
@tags("axis:happy-path", "cap:c2", "concern:metrics", "plane:control", "timing:real-time")
def run(ctx) -> None:
    """Two AdminCreateUser calls publish SignUpSuccesses Sum 2 under UserPoolClient=Admin, beside
    one self-service SignUp counted under the app client's own id."""
    cog, cw = ctx.client("cognito-idp"), ctx.client("cloudwatch")
    since = datetime.datetime.now(datetime.timezone.utc)
    pool_id = cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-obs-cip-admin-"),
        UserPoolTags={"sim2real:managed": "true", "sim2real:prefix": "sim2real-obs"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda _p=pool_id: cog.delete_user_pool(UserPoolId=_p))
    client_id = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-obs-cip-client-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(lambda _p=pool_id, _c=client_id: cog.delete_user_pool_client(UserPoolId=_p, ClientId=_c))

    for _ in range(2):
        name = ctx.unique_name("sim2real-obs-cip-admin-user-")
        cog.admin_create_user(UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS")
        ctx.on_cleanup(lambda _p=pool_id, _u=name: cog.admin_delete_user(UserPoolId=_p, Username=_u))
    self_name = ctx.unique_name("sim2real-obs-cip-self-user-")
    signed = cog.sign_up(ClientId=client_id, Username=self_name, Password=PASSWORD)
    ctx.on_cleanup(lambda _p=pool_id, _u=self_name: cog.admin_delete_user(UserPoolId=_p, Username=_u))
    assert signed["UserConfirmed"] is False, f"SignUp confirmed the user on its own: {signed!r}"

    client_dims = [("UserPool", pool_id), ("UserPoolClient", client_id)]
    admin_dims = [("UserPool", pool_id), ("UserPoolClient", "Admin")]
    control = _poll_until(lambda: _datapoints(cw, "SignUpSuccesses", client_dims, since),
                          lambda r: r is not None and r[1] >= 1, timeout_s=_METRIC_WAIT_S, interval_s=15.0,
                          description="SignUpSuccesses for the app client")
    assert control == (1.0, 1.0), f"the app client's SignUpSuccesses (Sum, SampleCount) is {control!r}"
    admin = _poll_until(lambda: _datapoints(cw, "SignUpSuccesses", admin_dims, since),
                        lambda r: r is not None and r[1] >= 2, timeout_s=30.0, interval_s=5.0,
                        description="SignUpSuccesses under UserPoolClient=Admin")
    assert admin == (2.0, 2.0), f"SignUpSuccesses under UserPoolClient=Admin is {admin!r}, expected (2.0, 2.0)"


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
