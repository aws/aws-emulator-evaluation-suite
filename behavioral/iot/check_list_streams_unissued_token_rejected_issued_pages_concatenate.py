"""list-streams-unissued-token-rejected-issued-pages-concatenate."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-streams-unissued-token-rejected-issued-pages-concatenate"
GROUP = "streams"
SERVICES = ["iot"]

_STREAM_COUNT = 3


def _gone_ok(undo, *absent_codes: str):
    """Wrap a delete so only the resource's own not-found codes count as already gone."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return _run


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _stream_ids_unpaged(iot):
    """Every stream id ListStreams returns, following each issued token with no page size."""
    ids, token = [], None
    for _ in range(50):
        kwargs = {"nextToken": token} if token else {}
        page = iot.list_streams(**kwargs)
        ids += [s["streamId"] for s in page["streams"]]
        token = page.get("nextToken")
        if not token:
            return ids
    raise AssertionError("ListStreams kept issuing tokens after 50 unpaged pages")


def _create_stream(iot, stream_id, role_arn, bucket, key):
    """CreateStream, retried while the new role is still propagating: IoT reads the file as the
    role at create time and refuses the stream until that read succeeds."""
    files = [{"fileId": 0, "s3Location": {"bucket": bucket, "key": key}}]
    propagating = ("InvalidRequestException", "UnauthorizedException")
    for attempt in range(8):
        try:
            return iot.create_stream(
                streamId=stream_id,
                description="paging sample",
                files=files,
                roleArn=role_arn,
                tags=[{"Key": "sim2real", "Value": CHECK}],
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in propagating or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListStreams pages of one stream concatenate to the unpaged listing with no stream twice,
    while a nextToken the service never issued is refused rather than read as an empty page.
    """
    iot = ctx.client("iot")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-iotstrm-").lower()
    create_args = {"Bucket": bucket}
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_gone_ok(lambda b=bucket: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    key = "payload.bin"
    s3.put_object(Bucket=bucket, Key=key, Body=b"\x01\x02\x03\x04stream-file")
    ctx.on_cleanup(
        _gone_ok(lambda b=bucket, k=key: s3.delete_object(Bucket=b, Key=k), "NoSuchBucket")
    )

    role = ctx.unique_name("sim2real-iotstrm-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"},
             "Action": "sts:AssumeRole"}
        ],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    read_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
             "Resource": f"arn:aws:s3:::{bucket}/*"}
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="read-stream-file",
                        PolicyDocument=json.dumps(read_policy))
    ctx.on_cleanup(_gone_ok(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="read-stream-file"),
        "NoSuchEntity",
    ))

    own = []
    for i in range(_STREAM_COUNT):
        stream_id = ctx.unique_name(f"sim2real-pg{i}-")
        _create_stream(iot, stream_id, role_arn, bucket, key)
        ctx.on_cleanup(_gone_ok(lambda s=stream_id: iot.delete_stream(streamId=s),
                                "ResourceNotFoundException"))
        own.append(stream_id)

    deadline = time.monotonic() + 60
    while True:
        unpaged = _stream_ids_unpaged(iot)
        if set(own) <= set(unpaged):
            break
        assert time.monotonic() < deadline, (
            f"unpaged ListStreams still lacks {len(set(own) - set(unpaged))} created stream(s) after 60 s"
        )
        time.sleep(2)

    paged, token, pages = [], None, 0
    while True:
        kwargs = {"maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = iot.list_streams(**kwargs)
        pages += 1
        assert len(page["streams"]) <= 1, (
            f"maxResults=1 returned {len(page['streams'])} streams on page {pages}"
        )
        paged += [s["streamId"] for s in page["streams"]]
        token = page.get("nextToken")
        if not token:
            break
        assert pages < 100, "ListStreams with maxResults=1 kept issuing tokens past 100 pages"

    for stream_id in own:
        assert paged.count(stream_id) == 1, (
            f"one created stream appears {paged.count(stream_id)} times across the pages"
        )
    own_paged = [s for s in paged if s in own]
    own_unpaged = [s for s in unpaged if s in own]
    assert own_paged == own_unpaged, (
        f"the pages order the created streams {[own.index(x) for x in own_paged]!r} (creation index), "
        f"the unpaged list {[own.index(x) for x in own_unpaged]!r}"
    )

    code, message = _refusal(
        lambda: iot.list_streams(maxResults=1, nextToken="sim2real-never-issued-token")
    )
    assert (code, message) == ("InvalidRequestException", "Invalid Token"), (
        f"an unissued nextToken got {code!r}: {message!r}"
    )

    again = iot.list_streams(maxResults=1)
    assert len(again["streams"]) == 1 and again.get("nextToken"), (
        f"the first page after the refusal was {again!r}, expected one stream and a token"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
