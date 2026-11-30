"""post-object-without-x-amz-date-rejected."""
from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import ssl
import time
import urllib.error
import urllib.request
import uuid
import xml.etree.ElementTree as ET

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "post-object-without-x-amz-date-rejected"
GROUP = "auth_enforcement"
SERVICES = ["s3"]

_PACE_S = 2
_PREFIX = "forms/"

# (variant, x-amz-date in the policy conditions, x-amz-date in the form, expected)
_NO_DATE = ("Bucket POST must contain a field named 'X-Amz-Date'.  If it is specified, please check "
            "the order of the fields.")
_VARIANTS = [
    ("with-date", True, True, (201, None)),
    ("no-date-anywhere", False, False, (400, ("InvalidArgument", _NO_DATE))),
    ("date-only-in-policy", True, False, (400, ("InvalidArgument", _NO_DATE))),
    ("with-date-again", True, True, (201, None)),
]


@tags(
    "axis:rejection",
    "cap:c2",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A SigV4 POST Object form must carry x-amz-date: one signed without it anywhere, or with it in
    the policy but not the form, is refused and stores nothing, while the same form with the field
    is stored.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-HTTPPOSTConstructPolicy.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-postdate-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_remove(s3, bucket))
    time.sleep(_PACE_S)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    target = _form_target(s3, bucket)
    access_key, secret_key, token = _signing_keys(ctx)

    observed = {}
    keys = {}
    dates = {}
    for variant, date_in_policy, date_in_form, _ in _VARIANTS:
        key = f"{_PREFIX}{variant}-{uuid.uuid4().hex[:12]}.txt"
        keys[variant] = key
        form, dates[variant] = _form(ctx.region, bucket, key, access_key, secret_key, token,
                                     date_in_policy=date_in_policy, date_in_form=date_in_form)
        time.sleep(_PACE_S)  # pacing between mutating calls
        status, body = _post(ctx, target, form, f"body of {variant}".encode())
        observed[variant] = (status, _error_of(body))

    for variant, _, _, (want_status, want_error) in _VARIANTS:
        if want_error is not None:
            want_error = (want_error[0], want_error[1].format(amz_date=dates[variant]))
        want = (want_status, want_error)
        assert observed[variant] == want, (
            f"variant {variant}: expected {want!r}, got {observed[variant]!r}; "
            f"every variant: {observed!r}"
        )

    # Only the accepted forms stored their object; a refused form left no key behind.
    stored = set()
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=_PREFIX):
        stored.update(o["Key"] for o in page.get("Contents", []))
    accepted = {keys[v] for v, _, _, (status, _) in _VARIANTS if status == 201}
    assert stored == accepted, (
        f"the bucket must hold exactly the accepted keys {sorted(accepted)!r}, "
        f"it lists {sorted(stored)!r}"
    )
    for variant in ("with-date", "with-date-again"):
        got = s3.get_object(Bucket=bucket, Key=keys[variant])["Body"].read()
        assert got == f"body of {variant}".encode(), f"{variant}: stored body {got!r}"


def _error_of(body: bytes):
    """(Code, Message) of an S3 XML error document, or None for a body that is not one."""
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return None
    if root.tag != "Error":
        return None
    return root.findtext("Code"), root.findtext("Message")


def _signing_keys(ctx):
    """The run's own key pair, through the context's sanctioned seam."""
    env = ctx.subprocess_env()
    access_key, secret_key = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert access_key and secret_key, "ctx.subprocess_env() carried no key pair to sign the form"
    return access_key, secret_key, env.get("AWS_SESSION_TOKEN")


def _hmac(key: bytes, text: str) -> bytes:
    return hmac.new(key, text.encode("utf-8"), hashlib.sha256).digest()


def _form(region, bucket, key, access_key, secret_key, token, *, date_in_policy, date_in_form):
    """The fields of a SigV4-signed POST policy form (all but `file`) and its x-amz-date value."""
    now = datetime.datetime.now(datetime.timezone.utc)
    day = now.strftime("%Y%m%d")
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    credential = f"{access_key}/{day}/{region}/s3/aws4_request"
    conditions = [
        {"bucket": bucket},
        {"key": key},
        {"x-amz-algorithm": "AWS4-HMAC-SHA256"},
        {"x-amz-credential": credential},
        {"success_action_status": "201"},
    ]
    if date_in_policy:
        conditions.append({"x-amz-date": amz_date})
    if token:
        conditions.append({"x-amz-security-token": token})
    expiry = (now + datetime.timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%SZ")
    policy = base64.b64encode(
        json.dumps({"expiration": expiry, "conditions": conditions}).encode("utf-8")).decode()
    signing_key = _hmac(_hmac(_hmac(_hmac(f"AWS4{secret_key}".encode("utf-8"), day), region), "s3"),
                        "aws4_request")
    fields = {
        "key": key,
        "x-amz-algorithm": "AWS4-HMAC-SHA256",
        "x-amz-credential": credential,
        "success_action_status": "201",
        "policy": policy,
        "x-amz-signature": hmac.new(signing_key, policy.encode("utf-8"),
                                    hashlib.sha256).hexdigest(),
    }
    if date_in_form:
        fields["x-amz-date"] = amz_date
    if token:
        fields["x-amz-security-token"] = token
    return fields, amz_date


def _form_target(s3, bucket):
    """The bucket's POST URL: the client's presigned PutObject URL for a probe key, minus key and
    query, so it follows whichever addressing style the client uses."""
    marker = "post-target-probe"
    url = s3.generate_presigned_url("put_object", Params={"Bucket": bucket, "Key": marker},
                                    ExpiresIn=60).split("?", 1)[0]
    assert url.endswith(f"/{marker}"), f"cannot derive the bucket URL from {url!r}"
    return url[: -len(marker)]


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) and verify else None)


def _post(ctx, url, fields, payload: bytes):
    """POST a multipart form (key first, file last) and return (status, body); one 307 is followed,
    since a global-host URL is redirected to the bucket's regional host."""
    boundary = f"sim2real-{uuid.uuid4().hex}"
    chunks = []
    for name in ["key", *[k for k in fields if k != "key"]]:
        chunks.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n"
                      f"{fields[name]}\r\n".encode("utf-8"))
    chunks.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; "
                  f"filename=\"f.txt\"\r\nContent-Type: text/plain\r\n\r\n".encode("utf-8"))
    chunks += [payload, f"\r\n--{boundary}--\r\n".encode("utf-8")]
    data = b"".join(chunks)

    def send(where):
        req = urllib.request.Request(where, data=data, method="POST", headers={
            "Content-Type": f"multipart/form-data; boundary={boundary}"})
        try:
            with urllib.request.urlopen(req, timeout=60, context=_tls(ctx.http_verify)) as resp:
                return resp.status, resp.read(), None
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read(), exc.headers.get("Location") if exc.code == 307 else None

    status, body, moved = send(url)
    if status == 307 and moved:
        status, body, _ = send(ctx.endpoint_url(moved))
    return status, body


def _empty_and_remove(s3, bucket):
    """Delete every object, then the bucket; only NoSuchBucket means it is already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
