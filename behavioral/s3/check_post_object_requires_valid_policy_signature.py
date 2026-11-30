"""post-object-requires-valid-policy-signature."""
from __future__ import annotations

from xml.etree import ElementTree

import requests
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "post-object-requires-valid-policy-signature"
GROUP = "post-object-auth"
SERVICES = ["s3"]

_OBJECT_KEY = "inbox/form-upload.txt"
_OBJECT_BODY = b"bytes a browser form tried to POST straight to S3"
_NO_SUCH_KEY = "The specified key does not exist."
_SIG_MISMATCH = (
    "The request signature we calculated does not match the signature you provided. "
    "Check your key and signing method."
)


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


def _post_form(ctx, url: str, key: str, fields: dict, body: bytes) -> tuple:
    """Send one browser multipart POST Object to the bucket root `url`. Returns (status_code,
    body-bytes)."""
    for _ in range(2):
        resp = requests.post(
            url,
            data=fields,
            files={"file": (key, body)},
            timeout=60,
            verify=ctx.http_verify,
            allow_redirects=False,
        )
        # One 307 is followed, as any client does: the bucket URL can land on S3's global host,
        # which redirects a new out-of-region bucket to its regional host before evaluating the
        # policy.
        location = resp.headers.get("Location") if resp.status_code == 307 else None
        if not location:
            break
        url = ctx.endpoint_url(location)
    return resp.status_code, resp.content


def _s3_error(body: bytes) -> tuple:
    """(Code, Message) from an S3 XML error body; (None, None) when the body is not one."""
    try:
        root = ElementTree.fromstring(body)
    except ElementTree.ParseError:
        return None, None
    return root.findtext("Code"), root.findtext("Message")


def _assert_refused(label: str, status: int, body: bytes, expected: tuple) -> None:
    """Assert the POST answered 403 with exactly the expected S3 error (Code, Message)."""
    got = _s3_error(body)
    assert (status, got) == (403, expected), (
        f"the POST form {label} answered {status} {got!r}, expected 403 {expected!r}"
    )


def _absent(s3, bucket: str, key: str) -> None:
    """Assert the owner's GetObject reports the key absent with NoSuchKey."""
    try:
        s3.get_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        err = exc.response["Error"]
        assert (err["Code"], err["Message"]) == ("NoSuchKey", _NO_SUCH_KEY), (
            f"GetObject on {key!r} failed with {err['Code']!r} {err['Message']!r}; expected "
            f"NoSuchKey {_NO_SUCH_KEY!r}"
        )
        return
    raise AssertionError(f"GetObject found {key!r}; an unsigned/forged POST must store nothing")


@tags("axis:rejection", "concern:negative-classes", "plane:data", "dp:endpoint",
      "cap:unclassified")
def run(ctx) -> None:
    """A browser POST Object to a private bucket with NO policy/signature, and one with a FORGED
    x-amz-signature, are each refused and store nothing; a correctly-signed POST policy stores it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-UsingHTTPPOST.html
    """
    s3 = ctx.client("s3")
    # Presign POST policies with SigV4 so the form carries x-amz-* fields.
    s3_post = ctx.client("s3", config=Config(signature_version="s3v4"))
    bucket = _make_bucket(ctx, s3)
    post_url = _bucket_post_url(ctx, s3, bucket)

    # NEGATIVE (a): a multipart POST carrying only the key, no policy and no signature.
    status, body = _post_form(ctx, post_url, _OBJECT_KEY, {"key": _OBJECT_KEY}, _OBJECT_BODY)
    # An anonymous form to a private bucket is an unauthenticated write, refused as such.
    _assert_refused("with no policy/signature", status, body, ("AccessDenied", "Access Denied"))
    _absent(s3, bucket, _OBJECT_KEY)

    # NEGATIVE (b): a correctly-built POST policy whose signature hex is then zeroed out.
    signed = s3_post.generate_presigned_post(Bucket=bucket, Key=_OBJECT_KEY, ExpiresIn=600)
    forged = dict(signed["fields"])
    original_sig = forged["x-amz-signature"]
    forged["x-amz-signature"] = "0" * len(original_sig)
    status, body = _post_form(ctx, post_url, _OBJECT_KEY, forged, _OBJECT_BODY)
    _assert_refused(
        "with a forged x-amz-signature", status, body, ("SignatureDoesNotMatch", _SIG_MISMATCH)
    )
    _absent(s3, bucket, _OBJECT_KEY)

    # POSITIVE CONTROL: the untampered signed form stores the object and HeadObject finds it.
    status, body = _post_form(ctx, post_url, _OBJECT_KEY, dict(signed["fields"]), _OBJECT_BODY)
    assert status == 204, (
        f"the correctly-signed POST policy answered {status} {_s3_error(body)[0]!r}, expected 204"
    )
    head = s3.head_object(Bucket=bucket, Key=_OBJECT_KEY)
    assert head["ContentLength"] == len(_OBJECT_BODY), (
        f"HeadObject reports ContentLength {head['ContentLength']}, expected {len(_OBJECT_BODY)}"
    )
    stored = s3.get_object(Bucket=bucket, Key=_OBJECT_KEY)["Body"].read()
    assert stored == _OBJECT_BODY, (
        f"the signed POST stored {stored!r}, expected {_OBJECT_BODY!r}"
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
    name = ctx.unique_name("sim2real-behav-postsig-")
    params = {"Bucket": name}
    # us-east-1 is the one region CreateBucket rejects an explicit LocationConstraint for.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _purge(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
