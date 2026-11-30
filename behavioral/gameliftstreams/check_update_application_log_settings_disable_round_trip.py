"""update-application-log-settings-disable-round-trip."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-application-log-settings-disable-round-trip"
GROUP = "state"
SERVICES = ["gameliftstreams"]

_LOG_PATHS = ["logs", "$HOME/.local/share/sim2real/run.log"]


def _undo(undo, *missing: str):
    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _poll(ctx, read, ok, label: str, limit_s: float = 600.0):
    """Read until ``ok`` accepts the answer, bounded by ``limit_s`` and the runner's time."""
    remaining = ctx.time_left()
    if remaining is not None:
        limit_s = min(limit_s, remaining - 30.0)
    stop = time.monotonic() + limit_s
    while True:
        answer = read()
        if ok(answer):
            return answer
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: not reached in {limit_s:.0f}s, last answer {answer!r}")
        time.sleep(2.0)


def _absent(gls, arn: str) -> bool:
    try:
        gls.get_application(Identifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _remove_application(ctx, gls, arn: str) -> None:
    _undo(lambda: gls.delete_application(Identifier=arn), "ResourceNotFoundException")()
    _poll(ctx, lambda: _absent(gls, arn), bool, "application removal", limit_s=300.0)


def _log_keys(s3, bucket: str, prefix: str) -> list:
    keys, token = [], None
    while True:
        kw = {"Bucket": bucket, "Prefix": prefix}
        if token:
            kw["ContinuationToken"] = token
        page = s3.list_objects_v2(**kw)
        keys += [o["Key"] for o in page.get("Contents", [])]
        token = page.get("NextContinuationToken")
        if not token:
            return keys


def _empty_prefix(s3, bucket: str, prefix: str) -> None:
    """Delete what the service wrote under the log prefix, so the bucket can go."""
    for key in _log_keys(s3, bucket, prefix):
        s3.delete_object(Bucket=bucket, Key=key)


def _bucket_with_build(ctx, s3) -> str:
    """A bucket holding a one-file Linux build, readable by the service and writable under logs."""
    name = ctx.unique_name("sim2real-glslog-").lower()[:63]
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=name, **where)
    ctx.on_cleanup(_undo(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    ctx.on_cleanup(lambda: _empty_prefix(s3, name, "applogs/"))
    s3.put_object(Bucket=name, Key="build/run.sh", Body=b"#!/bin/bash\nexec sleep 900\n")
    ctx.on_cleanup(_undo(lambda: s3.delete_object(Bucket=name, Key="build/run.sh"), "NoSuchBucket"))
    service = {"Service": "gameliftstreams.amazonaws.com"}
    same_account = {"StringEquals": {"aws:SourceAccount": ctx.account}}
    s3.put_bucket_policy(
        Bucket=name,
        Policy=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "ReadBuild",
                        "Effect": "Allow",
                        "Principal": service,
                        "Action": ["s3:GetObject", "s3:ListBucket"],
                        "Resource": [f"arn:aws:s3:::{name}", f"arn:aws:s3:::{name}/build/*"],
                        "Condition": same_account,
                    },
                    {
                        "Sid": "WriteLogs",
                        "Effect": "Allow",
                        "Principal": service,
                        "Action": "s3:PutObject",
                        "Resource": f"arn:aws:s3:::{name}/applogs/*",
                        "Condition": same_account,
                    },
                ],
            }
        ),
    )
    return name


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateApplication stores log paths and an output URI on a READY application, writes an
    access-check object to that URI, and an empty list with an empty URI turns logging off.
    """
    gls = ctx.client("gameliftstreams")
    s3 = ctx.client("s3")
    bucket = _bucket_with_build(ctx, s3)

    arn = gls.create_application(
        Description="sim2real-log-settings-app",
        RuntimeEnvironment={"Type": "UBUNTU", "Version": "22_04_LTS"},
        ExecutablePath="run.sh",
        ApplicationSourceUri=f"s3://{bucket}/build",
        Tags={"sim2real": CHECK},
    )["Arn"]
    ctx.on_cleanup(lambda: _remove_application(ctx, gls, arn))
    start = _poll(
        ctx,
        lambda: gls.get_application(Identifier=arn),
        lambda a: a["Status"] in ("READY", "ERROR"),
        "application processing",
    )
    assert start["Status"] == "READY", f"application ended {start['Status']!r}"
    assert "ApplicationLogOutputUri" not in start, "a new application already had a log URI"

    output_uri = f"s3://{bucket}/applogs"
    gls.update_application(
        Identifier=arn,
        Description="sim2real-logging-on",
        ApplicationLogPaths=_LOG_PATHS,
        ApplicationLogOutputUri=output_uri,
    )
    on = gls.get_application(Identifier=arn)
    assert on["Description"] == "sim2real-logging-on", f"Description read {on['Description']!r}"
    assert on.get("ApplicationLogPaths") == _LOG_PATHS, (
        f"ApplicationLogPaths read {on.get('ApplicationLogPaths')!r}, sent {_LOG_PATHS!r}"
    )
    assert on.get("ApplicationLogOutputUri") == output_uri, (
        f"ApplicationLogOutputUri read {on.get('ApplicationLogOutputUri')!r}"
    )
    assert on["Status"] == "READY", f"the update moved the application to {on['Status']!r}"
    # Accepting an output URI, the service proves it can write there with a marker object.
    probe = _poll(
        ctx,
        lambda: _log_keys(s3, bucket, "applogs/"),
        bool,
        "the service's write to the log destination",
        limit_s=120.0,
    )
    assert probe == ["applogs/gameliftstreams-logs-access-check"], (
        f"objects under the log prefix were {probe!r}"
    )

    gls.update_application(Identifier=arn, ApplicationLogPaths=[], ApplicationLogOutputUri="")
    off = gls.get_application(Identifier=arn)
    seen = (off.get("ApplicationLogPaths"), off.get("ApplicationLogOutputUri"))
    assert seen == ([], ""), f"after disabling, logging read {seen!r}, not ([], '')"
    assert off["Description"] == "sim2real-logging-on", (
        f"an update that omitted Description changed it to {off['Description']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
