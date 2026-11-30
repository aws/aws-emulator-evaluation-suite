"""user-auth-events-stream-sign-ins-into-s3-bucket."""
from __future__ import annotations

import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-auth-events-stream-sign-ins-into-s3-bucket"
GROUP = "log-delivery"
SERVICES = ["cognito-idp", "s3"]

_MARK = {"sim2real": "auth-events-to-s3"}
_DELIVERY_BUDGET_S = 900
_PASSWORD = "Sim2real-Pass-91!"


def _gone(undo, *missing: str):
    """Cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _make_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-xsvc-authlog-")[:63].lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    return name


def _empty_then_delete(s3, bucket: str, attempts: int = 6) -> None:
    """Empty the bucket and delete it, again if a late log object lands in between."""
    delay = 2.0
    for i in range(attempts):
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            keys = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or i == attempts - 1:
                raise
        time.sleep(delay)
        delay *= 2


def _point_logs_at(idp, pool_id: str, bucket_arn: str, attempts: int = 8) -> None:
    """SetLogDeliveryConfiguration, retried while a bucket made moments ago is not yet seen."""
    config = [{"EventSource": "userAuthEvents", "LogLevel": "INFO",
               "S3Configuration": {"BucketArn": bucket_arn}}]
    delay = 2.0
    for i in range(attempts):
        try:
            idp.set_log_delivery_configuration(UserPoolId=pool_id, LogConfigurations=config)
            return
        except ClientError as exc:
            if exc.response["Error"]["Message"] != "Invalid destination in the input." or i == attempts - 1:
                raise
            time.sleep(delay)
            delay = min(delay * 1.6, 10.0)


def _records(s3, bucket: str) -> list:
    """Every JSON record in every object the delivery wrote, gzip or plain."""
    out = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            raw = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read()
            if raw[:2] == b"\x1f\x8b":
                raw = gzip.decompress(raw)
            for line in raw.decode().splitlines():
                if line.strip():
                    out.append(json.loads(line))
    return out


def _sign_ins_by_outcome(records: list, username: str) -> dict:
    """The user's SignIn records grouped by eventResponse, each outcome a list."""
    grouped: dict = {}
    for rec in records:
        msg = rec.get("message") if isinstance(rec.get("message"), dict) else rec
        if msg.get("eventType") == "SignIn" and msg.get("userName") == username:
            grouped.setdefault(msg.get("eventResponse"), []).append(msg)
    return grouped


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:eventing", "plane:data", "dp:api")
def run(ctx) -> None:
    """With threat protection auditing, a pool streams its users' sign-in outcomes, passed and
    failed, into the S3 bucket named as its userAuthEvents destination.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pool-settings-adaptive-authentication.html
    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_SetLogDeliveryConfiguration.html
    """
    idp = ctx.client("cognito-idp")
    s3 = ctx.client("s3")

    bucket = _make_bucket(ctx, s3)
    ctx.on_cleanup(lambda: _empty_then_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in _MARK.items()]})

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-authlog-pool-"), UserPoolTier="PLUS",
        UserPoolAddOns={"AdvancedSecurityMode": "AUDIT"}, UserPoolTags=_MARK)["UserPool"]["Id"]
    ctx.on_cleanup(_gone(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-authlog",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    username = ctx.unique_name("sim2real-signer-").lower()
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_PASSWORD, Permanent=True)

    _point_logs_at(idp, pool_id, f"arn:aws:s3:::{bucket}")
    ctx.on_cleanup(lambda: idp.set_log_delivery_configuration(UserPoolId=pool_id, LogConfigurations=[]))

    signed = idp.admin_initiate_auth(UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
                                     AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD})
    assert "AccessToken" in signed.get("AuthenticationResult", {}), f"sign-in issued no tokens: {signed!r}"
    got = _refusal(lambda: idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD + "x"}))
    assert got == ("NotAuthorizedException", "Incorrect username or password."), f"wrong password gave {got!r}"

    left = ctx.time_left()
    budget = _DELIVERY_BUDGET_S if left is None else min(_DELIVERY_BUDGET_S, max(left - 90, left / 2))
    deadline = time.monotonic() + budget
    pause = 2.0
    while True:
        records = _records(s3, bucket)
        grouped = _sign_ins_by_outcome(records, username)
        if {"Pass", "Fail"} <= set(grouped) or time.monotonic() > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    counts = {outcome: len(grouped.get(outcome, [])) for outcome in ("Pass", "Fail")}
    assert counts == {"Pass": 1, "Fail": 1}, (
        f"after {budget:.0f}s the bucket holds the user's sign-ins by outcome "
        f"{ {o: len(r) for o, r in grouped.items()}!r} among {len(records)} record(s), "
        f"expected one Pass and one Fail")
    # A successful sign-in may also be delivered, under its own event id, before its outcome.
    pass_id = grouped["Pass"][0]["eventId"]
    extra = sorted((o, r["eventId"] == pass_id) for o, recs in grouped.items()
                   if o not in ("Pass", "Fail") for r in recs)
    assert set(extra) <= {("InProgress", True)}, (
        f"the bucket holds other sign-in records for the user as (outcome, is the passed event) {extra!r}")

    sub = {a["Name"]: a["Value"] for a in idp.admin_get_user(
        UserPoolId=pool_id, Username=username)["UserAttributes"]}["sub"]
    (passed,), (failed,) = grouped["Pass"], grouped["Fail"]
    for label, rec in (("passed", passed), ("failed", failed)):
        seen = (rec.get("eventType"), rec.get("userName"), rec.get("userPoolId"),
                rec.get("clientId"), rec.get("userSub"))
        assert seen == ("SignIn", username, pool_id, client_id, sub), (
            f"the {label} sign-in record names (type, user, pool, client, sub) {seen!r}")
    assert passed.get("challenges") == ["Password:Success"], f"passed challenges {passed.get('challenges')!r}"
    assert failed.get("challenges") == ["Password:Failure"], f"failed challenges {failed.get('challenges')!r}"
    assert passed["eventId"] != failed["eventId"], "both sign-ins were delivered under one event id"

    # The delivered events are the same events the pool's own history holds.
    history = {e["EventId"]: e["EventResponse"] for e in idp.admin_list_user_auth_events(
        UserPoolId=pool_id, Username=username, MaxResults=10)["AuthEvents"]}
    delivered = {passed["eventId"]: "Pass", failed["eventId"]: "Fail"}
    assert {k: history.get(k) for k in delivered} == delivered, (
        f"the pool's auth event history {history!r} does not hold the delivered events {delivered!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
