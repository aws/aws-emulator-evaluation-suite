"""presigned-url-signed-for-host-only-refuses-unsigned-x-amz-headers."""
from __future__ import annotations

import urllib.parse
import xml.etree.ElementTree as ET

import requests
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "presigned-url-signed-for-host-only-refuses-unsigned-x-amz-headers"
GROUP = "auth"
SERVICES = ["s3"]

_NOT_SIGNED = "There were headers present in the request which were not signed"
_PAYLOAD = b"invoice 4471, net 30\n"
_PUT_EXTRAS = [
    ("x-amz-meta-note", "draft"),
    ("x-amz-storage-class", "STANDARD_IA"),
    ("x-amz-tagging", "a=b"),
    ("x-amz-sdk-checksum-algorithm", "CRC32"),
]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where only the named not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _error_fields(body: bytes) -> tuple:
    """(Code, Message, HeadersNotSigned) of an S3 XML error body."""
    root = ET.fromstring(body)
    return (root.findtext("Code"), root.findtext("Message"), root.findtext("HeadersNotSigned"))


def _signed_headers(url: str) -> list:
    return urllib.parse.parse_qs(urllib.parse.urlsplit(url).query).get("X-Amz-SignedHeaders", [])


def _head_status(s3, bucket: str, key: str) -> str:
    try:
        s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "200"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """A SigV4 presigned PutObject or GetObject URL that signs only host is refused 403 AccessDenied
    naming the one x-amz-* header sent outside the signature, stores nothing, and the identical
    URL without that header is admitted.
    """
    s3 = ctx.client(
        "s3", config=Config(signature_version="s3v4", s3={"addressing_style": "virtual"})
    )
    bucket = ctx.unique_name("sim2real-behav-psh-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    def presign(op: str, key: str) -> str:
        url = s3.generate_presigned_url(op, Params={"Bucket": bucket, "Key": key},
                                        ExpiresIn=900)
        assert _signed_headers(url) == ["host"], (
            f"{op} URL signs {_signed_headers(url)!r}, expected only ['host']"
        )
        return url

    control_key = "inbox/control.txt"
    resp = requests.put(presign("put_object", control_key), data=_PAYLOAD,
                        verify=ctx.http_verify, timeout=30)
    assert resp.status_code == 200, (
        f"control presigned PUT answered {resp.status_code} {_error_fields(resp.content)!r}"
    )
    assert _head_status(s3, bucket, control_key) == "200", "control object is not readable"

    stored = {control_key}
    for i, (name, value) in enumerate(_PUT_EXTRAS):
        key = f"inbox/extra-{i}.txt"
        url = presign("put_object", key)
        refused = requests.put(url, data=_PAYLOAD, headers={name: value},
                               verify=ctx.http_verify, timeout=30)
        got = (refused.status_code, *_error_fields(refused.content))
        assert got == (403, "AccessDenied", _NOT_SIGNED, name), (
            f"presigned PUT with unsigned {name} answered {got!r}"
        )
        missing = _head_status(s3, bucket, key)
        assert missing == "404", f"refused PUT with {name} left {key!r}: HeadObject {missing!r}"

        again = requests.put(url, data=_PAYLOAD, verify=ctx.http_verify, timeout=30)
        assert again.status_code == 200, (
            f"the same URL without {name} answered {again.status_code}"
        )
        stored.add(key)

    get_url = presign("get_object", control_key)
    refused = requests.get(get_url, headers={"x-amz-meta-note": "draft"},
                           verify=ctx.http_verify, timeout=30)
    got = (refused.status_code, *_error_fields(refused.content))
    assert got == (403, "AccessDenied", _NOT_SIGNED, "x-amz-meta-note"), (
        f"presigned GET with unsigned x-amz-meta-note answered {got!r}"
    )
    plain = requests.get(get_url, verify=ctx.http_verify, timeout=30)
    assert (plain.status_code, plain.content) == (200, _PAYLOAD), (
        f"presigned GET without extra headers answered {plain.status_code} {plain.content[:60]!r}"
    )

    keys = {o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
            for o in page.get("Contents", [])}
    assert keys == stored, f"bucket lists {sorted(keys)!r}, expected {sorted(stored)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
