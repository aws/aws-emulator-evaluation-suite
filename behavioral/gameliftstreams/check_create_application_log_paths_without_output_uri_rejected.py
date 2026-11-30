"""create-application-log-paths-without-output-uri-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-application-log-paths-without-output-uri-rejected"
GROUP = "validation"
SERVICES = ["gameliftstreams"]

_RUNTIME = {"Type": "UBUNTU", "Version": "22_04_LTS"}
_ENTRY = "bin/serve.sh"
_PATHS = ["output/session.log"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateApplication refuses ApplicationLogPaths without an ApplicationLogOutputUri and creates no
    application; the identical request carrying an output URI creates one that stores both values.

    Reference: https://docs.aws.amazon.com/gameliftstreams/latest/apireference/API_CreateApplication.html
    """
    gls = ctx.client("gameliftstreams")
    s3 = ctx.client("s3")

    content = _make_bucket(ctx, s3, "sim2real-behav-glscrt-src-")
    s3.put_object(Bucket=content, Key=_ENTRY, Body=b"#!/bin/sh\ntrue\n")
    ctx.on_cleanup(_undo(lambda: s3.delete_object(Bucket=content, Key=_ENTRY), "NoSuchKey"))
    logs = _make_bucket(ctx, s3, "sim2real-behav-glscrt-log-")
    # The service may write into a log bucket it is given, so it is emptied before deletion.
    ctx.on_cleanup(lambda: _drain(s3, logs))
    s3.put_bucket_policy(Bucket=logs, Policy=_upload_policy(logs, ctx.account))

    refused_label = ctx.unique_name("sim2real-behav-glscrt-no-")
    request = {
        "RuntimeEnvironment": _RUNTIME,
        "ExecutablePath": "serve.sh",
        "ApplicationSourceUri": f"s3://{content}/bin",
        "ApplicationLogPaths": _PATHS,
        "Tags": {"sim2real": CHECK},
    }

    code, message = _refused(lambda: _create(ctx, gls, Description=refused_label, **request))
    assert (code, _trim(message)) == (
        "ValidationException",
        "'ApplicationLogOutputUri' and 'ApplicationLogPaths' cannot be set independently, "
        "they must both be specified or both be empty",
    ), f"unexpected refusal: {(code, message)!r}"
    leaked = [a for a in _all_applications(gls) if a.get("Description") == refused_label]
    assert leaked == [], f"a refused CreateApplication must create nothing, found {leaked!r}"

    # The legal neighbour: the identical request plus an output URI.
    output_uri = f"s3://{logs}/runs"
    created = _create(ctx, gls, Description=ctx.unique_name("sim2real-behav-glscrt-ok-"),
                      ApplicationLogOutputUri=output_uri, **request)
    stored = gls.get_application(Identifier=created["Arn"])
    assert stored.get("ApplicationLogPaths") == _PATHS, (
        f"GetApplication must return the log paths {_PATHS!r}, got {stored.get('ApplicationLogPaths')!r}"
    )
    assert stored.get("ApplicationLogOutputUri", "").rstrip("/") == output_uri, (
        f"GetApplication must return the output uri {output_uri!r}, got {stored.get('ApplicationLogOutputUri')!r}"
    )


def _create(ctx, gls, **params):
    """CreateApplication whose result, if any, is deleted at the end."""
    made = gls.create_application(**params)
    arn = made["Arn"]
    ctx.on_cleanup(lambda: _delete_app(gls, arn))
    return made


def _all_applications(gls):
    found, token = [], None
    for _ in range(50):
        page = gls.list_applications(**({"NextToken": token} if token else {}))
        found.extend(page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError("ListApplications did not finish paging within 50 pages")


def _make_bucket(ctx, s3, prefix):
    name = ctx.unique_name(prefix)
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_undo(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _drain(s3, bucket):
    for _ in range(10):
        keys = [o["Key"] for o in s3.list_objects_v2(Bucket=bucket).get("Contents", [])]
        if not keys:
            return
        for key in keys:
            s3.delete_object(Bucket=bucket, Key=key)
    raise AssertionError(f"objects remain in {bucket!r} after ten delete rounds")


def _upload_policy(bucket, account):
    """Lets GameLift Streams put log objects, for this account's requests only."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "gameliftstreams.amazonaws.com"},
            "Action": "s3:PutObject",
            "Resource": f"arn:aws:s3:::{bucket}/*",
            "Condition": {"StringEquals": {"aws:SourceAccount": account}},
        }],
    })


def _undo(fn, *absent_codes):
    def runner():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return runner


def _refused(fn):
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _trim(message):
    """GameLift Streams appends ' (Internal ID: <uuid>)' to each error message."""
    text, marker, suffix = message.rpartition(" (Internal ID: ")
    assert marker and suffix.endswith(")"), f"message lacks its internal id suffix: {message!r}"
    return text


def _delete_app(gls, arn, budget_s=600.0):
    """DeleteApplication is refused until processing ends, so wait for READY or ERROR first."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = gls.get_application(Identifier=arn)["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status in ("READY", "ERROR"):
            break
        if status == "DELETING" or time.monotonic() > deadline:
            raise AssertionError(f"application is {status!r}; cannot delete it")
        time.sleep(2.0)
    try:
        gls.delete_application(Identifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    while time.monotonic() < deadline:
        try:
            gls.get_application(Identifier=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2.0)
    raise AssertionError(f"application still readable {budget_s}s after DeleteApplication")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
