"""rename-object-token-reused-for-another-source-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rename-object-token-reused-for-another-source-rejected"
GROUP = "error-semantics"
SERVICES = ["s3"]

_INCONSISTENT = (
    "Parameters on this idempotent request are inconsistent with parameters used in previous "
    "request(s)."
)
_ABSENT = ("NoSuchKey", "The specified key does not exist.")


def _refusal(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return err.get("Code"), err.get("Message"), status
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _body(s3, bucket: str, key: str) -> bytes:
    return s3.get_object(Bucket=bucket, Key=key)["Body"].read()


def _teardown(undo, *gone: str):
    """Run ``undo``; only the listed not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _directory_bucket(ctx, control) -> str:
    """Create a directory bucket in the first zone of the Region that accepts one; return its name."""
    zones = ctx.client("ec2").describe_availability_zones(
        Filters=[{"Name": "zone-type", "Values": ["availability-zone"]}]
    )["AvailabilityZones"]
    zone_ids = sorted(z["ZoneId"] for z in zones)
    assert zone_ids, f"DescribeAvailabilityZones listed no zones in {ctx.region}"
    stem = ctx.unique_name("sim2real-rn-").lower()[:30].rstrip("-")
    refused = {}
    for zone_id in zone_ids:
        name = f"{stem}--{zone_id}--x-s3"
        try:
            control.create_bucket(
                Bucket=name,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone_id},
                    "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
                },
            )
        except ClientError as exc:
            refused[zone_id] = exc.response["Error"]["Code"]
            continue
        ctx.on_cleanup(_teardown(lambda b=name: control.delete_bucket(Bucket=b), "NoSuchBucket"))
        return name
    raise AssertionError(f"no zone in {ctx.region} accepted a directory bucket: {refused!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A RenameObject client token binds its source key: reusing it to move another source onto the
    same destination is refused with IdempotentParameterMismatch (400) and moves nothing, while
    repeating it with its original source is not refused as a mismatch.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_RenameObject.html
    """
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    s3 = ctx.client("s3")
    bucket = _directory_bucket(ctx, control)

    first, second, target = "inbox/first.txt", "inbox/second.txt", "filed/current.txt"
    for key, data in ((first, b"first draft\n"), (second, b"second draft\n")):
        s3.put_object(Bucket=bucket, Key=key, Body=data)
        ctx.on_cleanup(
            _teardown(lambda k=key: s3.delete_object(Bucket=bucket, Key=k), "NoSuchKey")
        )
    ctx.on_cleanup(
        _teardown(lambda: s3.delete_object(Bucket=bucket, Key=target), "NoSuchKey")
    )

    token = ctx.unique_name("rename-token-")
    s3.rename_object(Bucket=bucket, Key=target, RenameSource=first, ClientToken=token)
    moved = _body(s3, bucket, target)
    assert moved == b"first draft\n", f"the renamed destination holds {moved!r}"
    gone = _refusal(lambda: s3.get_object(Bucket=bucket, Key=first))
    assert gone[:2] == _ABSENT, f"the renamed source still reads, or reads as {gone!r}"

    code, message, status = _refusal(
        lambda: s3.rename_object(
            Bucket=bucket, Key=target, RenameSource=second, ClientToken=token
        )
    )
    assert (code, status) == ("IdempotentParameterMismatch", 400), (
        f"reusing the token for another source gave {(code, status)!r}"
    )
    assert message == _INCONSISTENT, f"refusal message was {message!r}"

    unchanged = _body(s3, bucket, target)
    assert unchanged == b"first draft\n", f"the refused rename overwrote the destination: {unchanged!r}"
    kept = _body(s3, bucket, second)
    assert kept == b"second draft\n", f"the refused rename disturbed its source: {kept!r}"

    # The same token with its original source is a retry of the first rename, not a mismatch.
    try:
        s3.rename_object(Bucket=bucket, Key=target, RenameSource=first, ClientToken=token)
        replay_code = None
    except ClientError as exc:
        replay_code = exc.response.get("Error", {}).get("Code")
    assert replay_code != "IdempotentParameterMismatch", (
        "repeating the rename with its own token and source was refused as a mismatch"
    )
    retried = _body(s3, bucket, target)
    assert retried == b"first draft\n", f"the repeated rename changed the destination: {retried!r}"
    still = _body(s3, bucket, second)
    assert still == b"second draft\n", f"the repeated rename disturbed the other source: {still!r}"

    # The same move under a token of its own goes through and replaces the destination.
    s3.rename_object(
        Bucket=bucket, Key=target, RenameSource=second,
        ClientToken=ctx.unique_name("rename-token-"),
    )
    replaced = _body(s3, bucket, target)
    assert replaced == b"second draft\n", f"after a fresh-token rename the destination holds {replaced!r}"
    vacated = _refusal(lambda: s3.get_object(Bucket=bucket, Key=second))
    assert vacated[:2] == _ABSENT, f"the second source still reads, or reads as {vacated!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
