"""create-bucket-name-with-a-leading-or-trailing-period-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-bucket-name-with-a-leading-or-trailing-period-rejected"
GROUP = "naming"
SERVICES = ["s3"]

_NOT_VALID = ("InvalidBucketName", "The specified bucket is not valid.")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was accepted, answering {answer.get('ResponseMetadata', {}).get('HTTPStatusCode')!r}")


def _drop_bucket(s3, name: str):
    """Teardown that deletes the bucket's objects and the bucket; only an absent bucket is tolerated."""

    def undo() -> None:
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                for item in page.get("Contents", []):
                    s3.delete_object(Bucket=name, Key=item["Key"])
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("NoSuchBucket", "InvalidBucketName"):
                raise

    return undo


def _create_args(ctx, name: str) -> dict:
    args: dict = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    return args


def _listed(s3, prefix: str) -> list[str]:
    pages = s3.get_paginator("list_buckets").paginate(Prefix=prefix)
    return sorted(b["Name"] for page in pages for b in page.get("Buckets", []))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A general purpose bucket name must begin and end with a letter or number: a name opening or
    closing with a period is refused and never created, while a period inside the name is legal.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucketnamingrules.html
    """
    s3 = ctx.client("s3")
    stem = ctx.unique_name("dotname-")
    inner = f"{stem}.inner7"

    # Legal neighbour: the same characters, the period inside the name and a digit at its end.
    ctx.on_cleanup(_drop_bucket(s3, inner))
    s3.create_bucket(**_create_args(ctx, inner))
    s3.head_bucket(Bucket=inner)

    trailing = f"{stem}.inner."
    ctx.on_cleanup(_drop_bucket(s3, trailing))
    got = _refusal(lambda: s3.create_bucket(**_create_args(ctx, trailing)))
    assert got == _NOT_VALID, f"a name ending in a period was answered {got!r}, expected {_NOT_VALID!r}"

    leading = f".{stem}.inner7"
    ctx.on_cleanup(_drop_bucket(s3, leading))
    got = _refusal(lambda: s3.create_bucket(**_create_args(ctx, leading)))
    assert got == _NOT_VALID, f"a name starting with a period was answered {got!r}, expected {_NOT_VALID!r}"

    under_stem = _listed(s3, stem)
    assert under_stem == [inner], (
        f"buckets listed under the check's stem were {under_stem!r}, expected only the legal neighbour"
    )
    under_dot = _listed(s3, f".{stem}")
    assert under_dot == [], f"a bucket starting with a period was listed: {under_dot!r}"

    # The legal neighbour is usable for objects, so the refusals were about the name alone.
    s3.put_object(Bucket=inner, Key="probe.txt", Body=b"period-inside")
    body = s3.get_object(Bucket=inner, Key="probe.txt")["Body"].read()
    assert body == b"period-inside", f"the legal neighbour returned {body!r} for the object it stored"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
