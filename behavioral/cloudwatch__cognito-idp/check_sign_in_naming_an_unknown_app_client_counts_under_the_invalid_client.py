"""sign-in-naming-an-unknown-app-client-counts-under-the-invalid-client."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sign-in-naming-an-unknown-app-client-counts-under-the-invalid-client"
GROUP = "metric-emission"
SERVICES = ["cloudwatch", "cognito-idp"]

PASSWORD = "Sup3r-Secret-Passw0rd!"
_METRIC_WAIT_S = 200.0
_UNKNOWN_CLIENT = "0000000000example0000000000"[:26]


def _error(fn) -> tuple[str, str]:
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:metrics", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An AdminInitiateAuth that names an app client the pool does not have is refused and is
    published as a zero SignInSuccesses sample under UserPoolClient=Invalid, beside the real
    client's successful sign-in sample."""
    cog, cw = ctx.client("cognito-idp"), ctx.client("cloudwatch")
    since = datetime.datetime.now(datetime.timezone.utc)
    pool_id = cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-obs-cip-invalid-"),
        UserPoolTags={"sim2real:managed": "true", "sim2real:prefix": "sim2real-obs"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda _p=pool_id: cog.delete_user_pool(UserPoolId=_p))
    client_id = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-obs-cip-client-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(lambda _p=pool_id, _c=client_id: cog.delete_user_pool_client(UserPoolId=_p, ClientId=_c))
    username = ctx.unique_name("sim2real-obs-cip-user-")
    cog.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(lambda _p=pool_id, _u=username: cog.admin_delete_user(UserPoolId=_p, Username=_u))
    cog.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=PASSWORD, Permanent=True)

    params = {"USERNAME": username, "PASSWORD": PASSWORD}
    cog.admin_initiate_auth(UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
                            AuthParameters=params)
    refused = _error(lambda: cog.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=_UNKNOWN_CLIENT, AuthFlow="ADMIN_USER_PASSWORD_AUTH", AuthParameters=params))
    assert refused == ("ResourceNotFoundException", f"User pool client {_UNKNOWN_CLIENT} does not exist."), (
        f"the unknown client was answered with {refused!r}")

    control = _poll_until(lambda: _datapoints(cw, "SignInSuccesses", [("UserPool", pool_id), ("UserPoolClient", client_id)], since),
                          lambda r: r is not None and r[1] >= 1, timeout_s=_METRIC_WAIT_S, interval_s=15.0,
                          description="SignInSuccesses for the real client")
    assert control == (1.0, 1.0), f"the real client's SignInSuccesses (Sum, SampleCount) is {control!r}"
    invalid = _poll_until(lambda: _datapoints(cw, "SignInSuccesses", [("UserPool", pool_id), ("UserPoolClient", "Invalid")], since),
                          lambda r: r is not None and r[1] >= 1, timeout_s=30.0, interval_s=5.0,
                          description="SignInSuccesses under UserPoolClient=Invalid")
    assert invalid == (0.0, 1.0), f"SignInSuccesses under UserPoolClient=Invalid is {invalid!r}, expected (0.0, 1.0)"
    leaked = _datapoints(cw, "SignInSuccesses", [("UserPool", pool_id), ("UserPoolClient", _UNKNOWN_CLIENT)], since)
    assert leaked is None, f"the raw unknown client id was published as a dimension value: {leaked!r}"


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
