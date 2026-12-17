"""cache-behavior-realtime-log-config-by-name-rejected-arn-attaches."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cache-behavior-realtime-log-config-by-name-rejected-arn-attaches"
GROUP = "realtime-logs"
SERVICES = ["cloudfront"]

#: AWS managed cache policy CachingDisabled, a public id every account can name.
_CACHING_DISABLED = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"


def _undo(fn, *gone: str):
    """Run a delete; the listed not-found codes mean it is already gone, anything else raises."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _rejection(fn, accepted=None) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an accepted call is handed to
    ``accepted`` (so what it created is torn down) and raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    if accepted is not None:
        accepted(out)
    raise AssertionError(f"the call was accepted: {out.get('Distribution', out)!r}")


def _await(read, ok, *, timeout_s: float, what: str):
    """Poll ``read`` until ``ok`` holds, from 2 s apart backing off to 20 s; raise at the deadline."""
    end = time.monotonic() + timeout_s
    pause = 2.0
    while True:
        got = read()
        if ok(got):
            return got
        if time.monotonic() >= end:
            raise AssertionError(f"{what} not reached in {timeout_s:.0f}s; last {got!r}")
        time.sleep(pause)
        pause = min(20.0, pause * 1.5)


def _drop_stream(kin, name: str) -> None:
    kin.delete_stream(StreamName=name, EnforceConsumerDeletion=True)


def _drop_role(iam, role: str, policy: str) -> None:
    iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _drop_distribution(cf, dist_id: str, timeout_s: float) -> None:
    """Wait until the disabled distribution is Deployed, delete it, and read it gone."""
    etag = _await(lambda: cf.get_distribution(Id=dist_id), lambda r: r["Distribution"][
        "Status"] == "Deployed", timeout_s=timeout_s, what="distribution Deployed")["ETag"]
    cf.delete_distribution(Id=dist_id, IfMatch=etag)


def _tagged(bucket_host: str, caller: str, log_ref: str) -> dict:
    """A tagged, disabled single-origin distribution whose default behavior names ``log_ref``."""
    return {"Tags": {"Items": [{"Key": "sim2real", "Value": CHECK}]}, "DistributionConfig": {
        "CallerReference": caller,
        "Comment": "sim2real realtime log attachment",
        "Enabled": False,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "own-bucket", "DomainName": bucket_host,
            "S3OriginConfig": {"OriginAccessIdentity": ""},
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "own-bucket",
            "ViewerProtocolPolicy": "https-only",
            "CachePolicyId": _CACHING_DISABLED,
            "RealtimeLogConfigArn": log_ref,
        },
    }}


def _listed(cf, **by) -> list[str]:
    """Ids of every distribution ListDistributionsByRealtimeLogConfig returns, all pages."""
    ids, marker = [], None
    while True:
        page = cf.list_distributions_by_realtime_log_config(
            **by, **({"Marker": marker} if marker else {}))["DistributionList"]
        ids.extend(d["Id"] for d in page.get("Items", []))
        if not page.get("IsTruncated"):
            return ids
        marker = page["NextMarker"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A cache behavior takes its real-time log configuration by ARN: the configuration's name in
    RealtimeLogConfigArn is refused and creates nothing, while its ARN attaches it to the behavior.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/real-time-logs.html
    """
    cf = ctx.client("cloudfront")
    kin = ctx.client("kinesis")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    base = ctx.unique_name("sim2real-xsvc-rtl-")

    bucket = f"{base}-origin"
    # S3's us-east-1 refuses a LocationConstraint; every other Region requires one.
    loc = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **loc)
    ctx.on_cleanup(_undo(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    stream = f"{base}-logs"
    kin.create_stream(StreamName=stream, ShardCount=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo(lambda: _drop_stream(kin, stream), "ResourceNotFoundException"))
    stream_arn = _await(lambda: kin.describe_stream_summary(StreamName=stream)[
        "StreamDescriptionSummary"], lambda d: d["StreamStatus"] == "ACTIVE", timeout_s=120.0,
        what="stream ACTIVE")["StreamARN"]

    role, policy = f"{base}-writer", "put-edge-logs"
    role_arn = iam.create_role(RoleName=role, Tags=[{"Key": "sim2real", "Value": CHECK}],
                               AssumeRolePolicyDocument=json.dumps({
                                   "Version": "2012-10-17", "Statement": [{
                                       "Effect": "Allow", "Action": "sts:AssumeRole",
                                       "Principal": {"Service": "cloudfront.amazonaws.com"}}]}),
                               )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: _drop_role(iam, role, policy), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Resource": stream_arn,
            "Action": ["kinesis:DescribeStreamSummary", "kinesis:DescribeStream",
                       "kinesis:PutRecord", "kinesis:PutRecords"]}]}))

    log_name = f"{base}-cfg"
    endpoint = {"StreamType": "Kinesis",
                "KinesisStreamConfig": {"RoleARN": role_arn, "StreamARN": stream_arn}}

    def create_log_config():
        for attempt in range(8):
            try:
                return cf.create_realtime_log_config(
                    Name=log_name, SamplingRate=100, Fields=["timestamp", "cs-uri-stem"],
                    EndPoints=[endpoint])["RealtimeLogConfig"]
            except ClientError as exc:
                # A new role can be refused until IAM has propagated it.
                if exc.response["Error"]["Code"] != "InvalidArgument" or attempt == 7:
                    raise
                time.sleep(2.0 * (attempt + 1))
        raise AssertionError("unreachable")

    log_cfg = create_log_config()
    ctx.on_cleanup(_undo(lambda: cf.delete_realtime_log_config(Name=log_name),
                         "NoSuchRealtimeLogConfig"))
    log_arn = log_cfg["ARN"]
    host = f"{bucket}.s3.{ctx.region}.amazonaws.com"

    def own(created: dict) -> str:
        """Register the teardown of a distribution this check created and return its id."""
        made_id = created["Distribution"]["Id"]
        ctx.on_cleanup(_undo(lambda: _drop_distribution(cf, made_id, 900.0),
                             "NoSuchDistribution"))
        return made_id

    code, message = _rejection(lambda: cf.create_distribution_with_tags(
        DistributionConfigWithTags=_tagged(host, f"{base}-by-name", log_name)), accepted=own)
    assert (code, message) == ("InvalidArgument", (
        "The parameter RealtimeLogConfigArn is invalid or does not exist.")), (
        f"a configuration name in RealtimeLogConfigArn was refused {code!r} {message!r}")
    assert _listed(cf, RealtimeLogConfigName=log_name) == [], (
        "the refused request left a distribution attached to the configuration")

    dist_id = own(cf.create_distribution_with_tags(
        DistributionConfigWithTags=_tagged(host, f"{base}-by-arn", log_arn)))
    budget = max(120.0, (ctx.time_left() or 900.0) - 150.0)
    attached = cf.get_distribution_config(Id=dist_id)["DistributionConfig"]["DefaultCacheBehavior"]
    assert attached.get("RealtimeLogConfigArn") == log_arn, (
        f"the default behavior carries RealtimeLogConfigArn {attached.get('RealtimeLogConfigArn')!r}")
    assert _await(lambda: _listed(cf, RealtimeLogConfigArn=log_arn), lambda ids: dist_id in ids,
                  timeout_s=60.0, what="the distribution listed under the configuration") == [
        dist_id], "the configuration lists distributions other than the one attached to it"

    _drop_distribution(cf, dist_id, budget)
    gone = _rejection(lambda: cf.get_distribution(Id=dist_id))
    assert gone == ("NoSuchDistribution", "The specified distribution does not exist."), (
        f"reading the deleted distribution answered {gone!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
