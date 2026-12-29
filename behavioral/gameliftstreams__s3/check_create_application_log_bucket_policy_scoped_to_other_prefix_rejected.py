"""create-application-log-bucket-policy-scoped-to-other-prefix-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-application-log-bucket-policy-scoped-to-other-prefix-rejected"
GROUP = "permissions"
SERVICES = ["gameliftstreams", "s3"]

_OUTPUT_PREFIX = "stream-logs"


def _teardown(undo, *missing: str):
    """Undo a create; only the listed not-found codes count as already undone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in missing:
                return
            raise

    return go


def _refusal(call):
    """``(code, message)`` of the refused ``call``; an accepted call fails the check."""
    try:
        accepted = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"CreateApplication was accepted: {accepted!r}")


def _without_request_tag(message: str) -> str:
    """The message minus the trailing ' (Internal ID: ...)' GameLift Streams appends."""
    head, sep, tail = message.rpartition(" (Internal ID: ")
    assert sep and tail.endswith(")"), f"no internal id suffix on {message!r}"
    return head


def _write_policy(partition: str, bucket: str, prefix: str, account: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "StreamsLogWrite",
            "Effect": "Allow",
            "Principal": {"Service": ["gameliftstreams.amazonaws.com"]},
            "Action": "s3:PutObject",
            "Resource": f"arn:{partition}:s3:::{bucket}/{prefix}/*",
            "Condition": {"StringEquals": {"aws:SourceAccount": account}},
        }],
    })


def _purge(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _delete_app(gls, app_id: str) -> None:
    deadline = time.monotonic() + 150
    while gls.get_application(Identifier=app_id)["Status"] not in ("READY", "ERROR"):
        if time.monotonic() > deadline:
            raise AssertionError("application never left processing, so it could not be deleted")
        time.sleep(2.0)
    gls.delete_application(Identifier=app_id)


def _apps_described(gls, description: str) -> list:
    found = []
    for page in gls.get_paginator("list_applications").paginate():
        found += [a["Id"] for a in page.get("Items", []) if a.get("Description") == description]
    return found


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateApplication refuses a log bucket whose policy lets GameLift Streams write only under
    another prefix and creates nothing; granting the output prefix itself lets the same call succeed.

    Reference: https://docs.aws.amazon.com/gameliftstreams/latest/developerguide/applications.html
    """
    s3 = ctx.client("s3")
    gls = ctx.client("gameliftstreams")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    bucket = ctx.unique_name("sim2real-xsvc-glsacl-").lower()
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(_teardown(lambda: _purge(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="pkg/run.sh", Body=b"#!/bin/sh\nexec sleep 600\n")

    # The only break: the service may write beside the output prefix, not under it.
    s3.put_bucket_policy(Bucket=bucket, Policy=_write_policy(partition, bucket, "other-logs", ctx.account))

    description = ctx.unique_name("sim2real-xsvc-acl-")
    request = {
        "Description": description,
        "RuntimeEnvironment": {"Type": "UBUNTU", "Version": "22_04_LTS"},
        "ExecutablePath": "run.sh",
        "ApplicationSourceUri": f"s3://{bucket}/pkg/",
        "ApplicationLogPaths": ["logs"],
        "ApplicationLogOutputUri": f"s3://{bucket}/{_OUTPUT_PREFIX}",
        "Tags": {"sim2real": CHECK},
    }

    created: list = []

    def remove_created() -> None:
        for app_id in created:
            _delete_app(gls, app_id)

    ctx.on_cleanup(_teardown(remove_created, "ResourceNotFoundException"))

    code, message = _refusal(lambda: created.append(gls.create_application(**request)["Id"]))
    assert (code, _without_request_tag(message)) == (
        "ValidationException",
        "The 'gameliftstreams.amazonaws.com' service does not have permission to perform "
        "s3:PutObject actions at the specified output URI",
    ), f"refusal was {(code, message)!r}"
    leaked = _apps_described(gls, description)
    assert leaked == [], f"the refused create still left {len(leaked)} application(s) with its description"

    s3.put_bucket_policy(Bucket=bucket, Policy=_write_policy(partition, bucket, _OUTPUT_PREFIX, ctx.account))
    attempt = 0
    while True:
        try:
            created.append(gls.create_application(**request)["Id"])
            break
        except ClientError as exc:
            attempt += 1
            # A replaced bucket policy can take a moment to reach the service's write probe.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt >= 6:
                raise
            time.sleep(2.0 * attempt)

    assert re.fullmatch(r"a-[A-Za-z0-9-]{1,30}", created[-1]), f"accepted application Id {created[-1]!r} is not a-<id>"
    stored = gls.get_application(Identifier=created[-1])
    assert stored.get("ApplicationLogOutputUri", "").rstrip("/") == f"s3://{bucket}/{_OUTPUT_PREFIX}", (
        f"the accepted create stored log output {stored.get('ApplicationLogOutputUri')!r}"
    )
    assert stored.get("ApplicationLogPaths") == ["logs"], f"stored log paths {stored.get('ApplicationLogPaths')!r}"
    listed = []
    deadline = time.monotonic() + 60
    while created[-1] not in listed and time.monotonic() < deadline:
        listed = _apps_described(gls, description)
        if created[-1] not in listed:
            time.sleep(2.0)
    assert listed == [created[-1]], f"applications with the description after the accepted create: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
