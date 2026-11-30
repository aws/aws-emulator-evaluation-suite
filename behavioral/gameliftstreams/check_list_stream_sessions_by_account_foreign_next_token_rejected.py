"""list-stream-sessions-by-account-foreign-next-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-stream-sessions-by-account-foreign-next-token-rejected"
GROUP = "pagination"
SERVICES = ["gameliftstreams"]

TOKEN_REFUSAL = (
    "'NextToken' pagination value does not match a previously returned value "
    "from the same operation"
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A NextToken that ListApplications really issued pages ListApplications, yet
    ListStreamSessionsByAccount refuses it: a pagination token is bound to the operation that issued it.

    Reference: https://docs.aws.amazon.com/gameliftstreams/latest/apireference/API_ListStreamSessionsByAccount.html
    """
    gl = ctx.client("gameliftstreams")
    s3 = ctx.client("s3")

    bucket = _content_bucket(ctx, s3)
    for n in range(2):
        app = gl.create_application(
            Description=ctx.unique_name(f"sim2real-gls-tok{n}-"),
            RuntimeEnvironment={"Type": "UBUNTU", "Version": "22_04_LTS"},
            ExecutablePath="launch.sh",
            ApplicationSourceUri=f"s3://{bucket}/content/",
            Tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(lambda arn=app["Arn"]: _delete_application(gl, arn))

    # With at least the two applications above in the Region, a one-item page always has a successor.
    first = _first_page_with_token(gl)
    token = first["NextToken"]

    # Positive control: the token is genuine, so the operation that issued it serves the next page.
    second = gl.list_applications(MaxResults=1, NextToken=token)
    first_arns = [a["Arn"] for a in first["Items"]]
    second_arns = [a["Arn"] for a in second["Items"]]
    assert len(second_arns) == 1, f"expected one application on the issued page, got {second_arns!r}"
    assert second_arns[0] not in first_arns, (
        f"the issued token repeated the first page's entry: first={first_arns!r} second={second_arns!r}"
    )

    got = _refusal(lambda: gl.list_stream_sessions_by_account(MaxResults=1, NextToken=token))
    assert got == ("ValidationException", TOKEN_REFUSAL), (
        f"expected ('ValidationException', {TOKEN_REFUSAL!r}) for a ListApplications token, got {got!r}"
    )

    # The identical request without the foreign token is served.
    served = gl.list_stream_sessions_by_account(MaxResults=1)
    assert isinstance(served.get("Items"), list) and len(served["Items"]) <= 1, (
        f"expected at most one stream session without a token, got {served.get('Items')!r}"
    )


def _refusal(call):
    """(code, message without its per-request Internal ID) of a refused call; success raises."""
    try:
        result = call()
    except ClientError as exc:
        err = exc.response["Error"]
        message = err.get("Message", "")
        stable, marker, tail = message.rpartition(" (Internal ID: ")
        assert marker and tail.endswith(")"), f"message lacks its Internal ID suffix: {message!r}"
        return err["Code"], stable
    raise AssertionError(f"expected the token to be refused, but the call returned {result!r}")


def _first_page_with_token(gl, budget_s=60.0):
    """Poll a one-item ListApplications page until it carries a NextToken (list after create)."""
    deadline = time.monotonic() + budget_s
    while True:
        page = gl.list_applications(MaxResults=1)
        if page.get("NextToken"):
            return page
        if time.monotonic() >= deadline:
            raise AssertionError(f"a one-item ListApplications page never carried a NextToken: {page!r}")
        time.sleep(2.0)


def _content_bucket(ctx, s3):
    bucket = ctx.unique_name("sim2real-gls-tok-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_object(Bucket=bucket, Key="content/launch.sh", Body=b"#!/bin/sh\nexit 0\n")
    return bucket


def _empty_and_delete_bucket(s3, bucket):
    try:
        for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _delete_application(gl, arn, attempts=8):
    """DeleteApplication refuses an application still being processed; back off and retry, bounded."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            gl.delete_application(Identifier=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ValidationException" or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 10.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
