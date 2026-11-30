"""post-object-with-valid-policy-stores-the-object."""
from __future__ import annotations

from xml.etree import ElementTree

import requests
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "post-object-with-valid-policy-stores-the-object"
GROUP = "post-object"
SERVICES = ["s3"]

_OBJECT_KEY = "inbox/form-upload.txt"
_OBJECT_BODY = b"bytes a browser form posted under a correctly-signed policy"


def _bucket_post_url(ctx, s3, bucket: str) -> str:
    """The POST Object target (bucket root, trailing slash): a presigned PutObject URL with its
    query and probe key stripped, which suits either addressing style the target uses."""
    probe_key = "post-object-endpoint-probe"
    presigned = s3.generate_presigned_url(
        "put_object", Params={"Bucket": bucket, "Key": probe_key}, ExpiresIn=60
    )
    base = presigned.split("?", 1)[0]
    assert base.endswith("/" + probe_key), (
        f"cannot derive the bucket URL: the presigned PutObject URL {base!r} does not end in "
        f"/{probe_key}"
    )
    return base[: -len(probe_key)]


def _s3_error_code(body: bytes):
    """The Code of an S3 XML error body; None when the body is not one."""
    try:
        return ElementTree.fromstring(body).findtext("Code")
    except ElementTree.ParseError:
        return None


@tags("axis:happy-path", "concern:data-plane", "plane:data", "dp:endpoint", "cap:c1")
def run(ctx) -> None:
    """A browser multipart POST Object sent with a correctly-signed POST policy answers 204 and the
    bucket then holds exactly that one key with the posted bytes.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-UsingHTTPPOST.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)
    # Presign with SigV4 explicitly, so the form does not depend on the SDK's default signer.
    s3_post = ctx.client("s3", config=Config(signature_version="s3v4"))
    form = s3_post.generate_presigned_post(Bucket=bucket, Key=_OBJECT_KEY, ExpiresIn=600)

    url = _bucket_post_url(ctx, s3, bucket)
    # One 307 is followed, as any client does: the bucket URL can land on S3's global host,
    # which redirects a new out-of-region bucket to its regional host before evaluating the
    # policy.
    for _ in range(2):
        resp = requests.post(
            url,
            data=dict(form["fields"]),
            files={"file": (_OBJECT_KEY, _OBJECT_BODY)},
            timeout=60,
            verify=ctx.http_verify,
            allow_redirects=False,
        )
        location = resp.headers.get("Location") if resp.status_code == 307 else None
        if not location:
            break
        url = ctx.endpoint_url(location)
    assert resp.status_code == 204, (
        f"the signed POST policy answered {resp.status_code} "
        f"{_s3_error_code(resp.content)!r}, expected 204"
    )

    stored = s3.get_object(Bucket=bucket, Key=_OBJECT_KEY)["Body"].read()
    assert stored == _OBJECT_BODY, f"the POST stored {stored!r}, expected {_OBJECT_BODY!r}"
    keys = {entry["Key"]
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
            for entry in page.get("Contents", [])}
    assert keys == {_OBJECT_KEY}, (
        f"the POST left the bucket holding {sorted(keys)!r}, expected only the signed key"
    )


def _purge(s3, bucket: str) -> None:
    """Empty the bucket, then delete it; a NoSuchBucket is treated as already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for entry in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _make_bucket(ctx, s3) -> str:
    """Create a private, tagged bucket of this check's own and register its teardown."""
    name = ctx.unique_name("sim2real-behav-postok-")
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _purge(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
