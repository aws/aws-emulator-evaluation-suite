"""post-object-rejects-wrong-key-and-stripped-algorithm."""
from __future__ import annotations

from xml.etree import ElementTree

import requests
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "post-object-rejects-wrong-key-and-stripped-algorithm"
GROUP = "post-object-auth"
SERVICES = ["s3"]

_OBJECT_KEY = "inbox/form-upload.txt"
_OBJECT_BODY = b"bytes a malformed browser form tried to POST"
# AWS's published example access key id (from its documentation); it belongs to no account.
_UNKNOWN_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
_NO_SUCH_KEY = "The specified key does not exist."
_UNKNOWN_KEY_MESSAGE = "The AWS Access Key Id you provided does not exist in our records."
_NO_ALGORITHM_MESSAGE = (
    "Bucket POST must contain a field named 'X-Amz-Algorithm'.  If it is specified, please "
    "check the order of the fields."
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


def _refused(ctx, url, key, fields, want_status: int, code: str, message: str, label: str):
    """Assert a POST form is refused with exactly this S3 error."""
    status, body = _post_form(ctx, url, key, fields, _OBJECT_BODY)
    _assert_refused(label, status, body, want_status, code, message)


def _s3_error(body: bytes) -> tuple:
    """(Code, Message) from an S3 XML error body; (None, None) when the body is not one."""
    try:
        root = ElementTree.fromstring(body)
    except ElementTree.ParseError:
        return None, None
    return root.findtext("Code"), root.findtext("Message")


def _assert_refused(
    label: str, status: int, body: bytes, want_status: int, code: str, message: str
) -> None:
    """Assert the POST answered `want_status` with exactly this S3 error Code and Message."""
    got_code, got_message = _s3_error(body)
    assert (status, got_code, got_message) == (want_status, code, message), (
        f"the POST form {label} answered {status} {got_code!r} {got_message!r}, expected "
        f"{want_status} {code!r} {message!r}"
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
    raise AssertionError(f"GetObject found {key!r}; a refused POST must store nothing")


@tags("axis:rejection", "concern:negative-classes", "plane:data", "dp:endpoint",
      "cap:unclassified")
def run(ctx) -> None:
    """POST Object forms naming an access key that exists in no account, or missing the
    x-amz-algorithm field, are each refused and store nothing; the valid form stores the object.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-UsingHTTPPOST.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)
    post_url = _bucket_post_url(ctx, s3, bucket)
    # Presign with SigV4 so the form carries the x-amz-* fields the negatives tamper with.
    s3_post = ctx.client("s3", config=Config(signature_version="s3v4"))
    signed = s3_post.generate_presigned_post(Bucket=bucket, Key=_OBJECT_KEY, ExpiresIn=600)

    # NEGATIVE 1: the x-amz-credential names AWS's documentation example key, which no account owns.
    wrong_key = dict(signed["fields"])
    _, scope = wrong_key["x-amz-credential"].split("/", 1)
    wrong_key["x-amz-credential"] = f"{_UNKNOWN_ACCESS_KEY}/{scope}"
    _refused(ctx, post_url, _OBJECT_KEY, wrong_key, 403, "InvalidAccessKeyId",
             _UNKNOWN_KEY_MESSAGE, "naming an unknown access key")
    _absent(s3, bucket, _OBJECT_KEY)

    # NEGATIVE 2: the x-amz-algorithm field the policy was signed under is stripped out.
    no_algorithm = dict(signed["fields"])
    no_algorithm.pop("x-amz-algorithm", None)
    _refused(ctx, post_url, _OBJECT_KEY, no_algorithm, 400, "InvalidArgument", _NO_ALGORITHM_MESSAGE,
             "missing x-amz-algorithm")
    _absent(s3, bucket, _OBJECT_KEY)

    # POSITIVE CONTROL: the untampered form stores the object.
    status, body = _post_form(ctx, post_url, _OBJECT_KEY, dict(signed["fields"]), _OBJECT_BODY)
    assert status == 204, (
        f"the correctly-signed POST policy answered {status} {_s3_error(body)[0]!r}, expected 204"
    )
    stored = s3.get_object(Bucket=bucket, Key=_OBJECT_KEY)["Body"].read()
    assert stored == _OBJECT_BODY, (
        f"the valid POST stored {stored!r}, expected {_OBJECT_BODY!r}"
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
    name = ctx.unique_name("sim2real-behav-postkey-")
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
