"""update-application-log-paths-without-output-uri-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-application-log-paths-without-output-uri-rejected"
GROUP = "state"
SERVICES = ["gameliftstreams"]

_PATHS = ["Saved/Logs"]
_REFUSAL = (
    "ValidationException",
    "'ApplicationLogOutputUri' and 'ApplicationLogPaths' cannot be set independently, "
    "they must both be specified or both be empty",
)
_REQUEST_SUFFIX = re.compile(r" \(Internal ID: [0-9a-f-]+\)")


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
    name = ctx.unique_name("sim2real-glsnouri-").lower()[:63]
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


def _refusal(call) -> tuple:
    """The (code, message) ``call`` raises; a success raises too, quoting the answer."""
    try:
        answer = call()
    except ClientError as exc:
        text = exc.response["Error"]["Message"]
        # Every refusal ends with a per-request id; the text before it is the stable message.
        tail = _REQUEST_SUFFIX.search(text)
        assert tail and tail.end() == len(text), f"no trailing request id in {text!r}"
        return exc.response["Error"]["Code"], text[: tail.start()]
    raise AssertionError(f"the update was accepted: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateApplication refuses log paths without an output URI to copy them to and stores
    nothing; the same paths with an output URI are accepted and read back.
    """
    gls = ctx.client("gameliftstreams")
    s3 = ctx.client("s3")
    bucket = _bucket_with_build(ctx, s3)

    arn = gls.create_application(
        Description="sim2real-log-uri-required-app",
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

    code, message = _refusal(
        lambda: gls.update_application(
            Identifier=arn, Description="sim2real-refused-update", ApplicationLogPaths=_PATHS
        )
    )
    assert (code, message) == _REFUSAL, f"refusal was {code!r}: {message!r}"
    unchanged = gls.get_application(Identifier=arn)
    assert "ApplicationLogPaths" not in unchanged, (
        f"a refused update stored log paths {unchanged.get('ApplicationLogPaths')!r}"
    )
    assert unchanged["Description"] == "sim2real-log-uri-required-app", (
        f"a refused update changed Description to {unchanged['Description']!r}"
    )

    destination = f"s3://{bucket}/applogs"
    gls.update_application(
        Identifier=arn,
        Description="sim2real-refused-update",
        ApplicationLogPaths=_PATHS,
        ApplicationLogOutputUri=destination,
    )
    stored = gls.get_application(Identifier=arn)
    assert stored.get("ApplicationLogPaths") == _PATHS, (
        f"ApplicationLogPaths read {stored.get('ApplicationLogPaths')!r}, sent {_PATHS!r}"
    )
    assert stored.get("ApplicationLogOutputUri") == destination, (
        f"ApplicationLogOutputUri read {stored.get('ApplicationLogOutputUri')!r}"
    )
    assert stored["Description"] == "sim2real-refused-update", (
        f"Description read {stored['Description']!r} after the accepted update"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
