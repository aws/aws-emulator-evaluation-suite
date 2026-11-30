"""s3v-vbi-kms-encryption-without-a-key-arn-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3v-vbi-kms-encryption-without-a-key-arn-rejected"
GROUP = "vector-bucket-indexes-rejected"
SERVICES = ["s3vectors"]

_DIM = 123

MSG_KMS_NO_KEY = "kmsKeyArn must be specified when sseType is set to aws:kms"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateIndex with sseType aws:kms and no kmsKeyArn is refused ValidationException with the
    exact message, not silently downgraded to the bucket's own AES256; the rejected index never
    exists. The control is a sibling index created in the same bucket with no override.
    """
    s3v = ctx.client("s3vectors")
    bucket = _new_bucket(ctx, s3v, "sim2real-scn-vbi-", encryptionConfiguration={"sseType": "AES256"})
    control = _new_index(s3v, bucket, "idx-control")
    assert s3v.get_index(vectorBucketName=bucket, indexName=control["name"])["index"]["indexArn"] == (
        control["arn"]), "the control index must be created as declared"

    rejected = ctx.unique_name("idx-kms-rejected-")
    ctx.on_cleanup(lambda: _drop_index(s3v, bucket, rejected))  # only reached if wrongly accepted
    got = _error(lambda: s3v.create_index(
        vectorBucketName=bucket, indexName=rejected, dataType="float32", dimension=_DIM,
        distanceMetric="cosine", encryptionConfiguration={"sseType": "aws:kms"}))
    assert got == ("ValidationException", MSG_KMS_NO_KEY), (
        f"aws:kms without kmsKeyArn must be refused with the exact message; got {got!r}"
    )

    absent = _error(lambda: s3v.get_index(vectorBucketName=bucket, indexName=rejected))
    assert absent[0] == "NotFoundException", f"the refused index must not exist; got {absent!r}"
    names = [i["indexName"] for i in s3v.list_indexes(vectorBucketName=bucket)["indexes"]]
    assert names == [control["name"]], f"only the control index may exist; listed {names!r}"


def _new_bucket(ctx, s3v, prefix: str, **kwargs) -> str:
    """A fresh vector bucket under ctx.unique_name; its cleanup is registered before anything lands."""
    bucket = ctx.unique_name(prefix)
    s3v.create_vector_bucket(vectorBucketName=bucket, **kwargs)
    ctx.on_cleanup(lambda: _drop_bucket(s3v, bucket))
    return bucket


def _drop_bucket(s3v, bucket: str) -> None:
    """Delete every index (vectors go with it), then the bucket; a failed delete raises."""
    from botocore.exceptions import ClientError

    try:
        token = None
        while True:
            kw = {"vectorBucketName": bucket}
            if token:
                kw["nextToken"] = token
            page = s3v.list_indexes(**kw)
            for idx in page.get("indexes") or []:
                s3v.delete_index(vectorBucketName=bucket, indexName=idx["indexName"])
            token = page.get("nextToken")
            if not token:
                break
        s3v.delete_vector_bucket(vectorBucketName=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        raise


def _drop_index(s3v, bucket: str, name: str) -> None:
    """Delete one index by name; a failed delete raises unless it is already gone."""
    from botocore.exceptions import ClientError

    try:
        s3v.delete_index(vectorBucketName=bucket, indexName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        raise


def _new_index(s3v, bucket: str, name: str, *, dimension: int = _DIM, metric: str = "cosine") -> dict:
    """Create a float32 index in `bucket` (the bucket's cleanup deletes it); return its name and ARN."""
    resp = s3v.create_index(
        vectorBucketName=bucket,
        indexName=name,
        dataType="float32",
        dimension=dimension,
        distanceMetric=metric,
    )
    return {"name": name, "arn": resp["indexArn"]}


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; raises itself when the call SUCCEEDS (real AWS rejects it)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
