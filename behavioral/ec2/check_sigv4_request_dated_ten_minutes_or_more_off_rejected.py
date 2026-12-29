"""sigv4-request-dated-ten-minutes-or-more-off-rejected."""
from __future__ import annotations

import datetime
import hashlib
import hmac
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sigv4-request-dated-ten-minutes-or-more-off-rejected"
GROUP = "auth"
SERVICES = ["ec2"]

_API_VERSION = "2016-11-15"
# Reads taken after the admitted tags appear, 2 s apart, so a refused tag applied late shows.
_SETTLE_READS = 5
_FAR = datetime.timedelta(minutes=20)
_NEAR_OUT = datetime.timedelta(minutes=10)
_NEAR_IN = datetime.timedelta(minutes=3)


def _delete_dhcp_options(ec2, opts: str) -> None:
    """Delete ``opts``; a not-found answer right after the create is retried, since the new set
    may not be visible yet, and one that never clears raises."""
    for attempt in range(8):
        try:
            ec2.delete_dhcp_options(DhcpOptionsId=opts)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidDhcpOptionsID.NotFound":
                raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"DHCP options set {opts!r} was never visible to DeleteDhcpOptions")


def _tag_when_visible(ec2, opts: str, key: str, value: str) -> None:
    """CreateTags on a new set, retried while the set is not yet visible."""
    for attempt in range(8):
        try:
            ec2.create_tags(Resources=[opts], Tags=[{"Key": key, "Value": value}])
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidDhcpOptionsID.NotFound":
                raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"DHCP options set {opts!r} never became visible to CreateTags")


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _hmac(key: bytes, text: str) -> bytes:
    return hmac.new(key, text.encode("utf-8"), hashlib.sha256).digest()


def _signed_headers(creds, region: str, host: str, body: bytes, when: datetime.datetime) -> dict:
    """SigV4 headers for a Query POST to EC2, computed for the instant ``when``."""
    stamp = when.strftime("%Y%m%dT%H%M%SZ")
    day = when.strftime("%Y%m%d")
    headers = {
        "content-type": "application/x-www-form-urlencoded; charset=utf-8",
        "host": host,
        "x-amz-date": stamp,
    }
    if creds.token:
        headers["x-amz-security-token"] = creds.token
    names = sorted(headers)
    canonical = "\n".join([
        "POST", "/", "",
        "".join(f"{n}:{headers[n]}\n" for n in names),
        ";".join(names),
        _digest(body),
    ])
    scope = f"{day}/{region}/ec2/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", stamp, scope, _digest(canonical.encode("utf-8"))])
    key = _hmac(("AWS4" + creds.secret_key).encode("utf-8"), day)
    for part in (region, "ec2", "aws4_request"):
        key = _hmac(key, part)
    signature = hmac.new(key, to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    headers["authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={creds.access_key}/{scope}, "
        f"SignedHeaders={';'.join(names)}, Signature={signature}"
    )
    return headers


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _post(url: str, headers: dict, body: bytes, context) -> tuple[int, ET.Element]:
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, context=context, timeout=60) as resp:
            return resp.status, ET.fromstring(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, ET.fromstring(exc.read())


def _error(root: ET.Element) -> tuple[str, str]:
    """(Code, Message) of an EC2 Query error document."""
    found = {}
    for el in root.iter():
        if _local(el.tag) in ("Code", "Message") and _local(el.tag) not in found:
            found[_local(el.tag)] = (el.text or "")
    return found.get("Code", ""), found.get("Message", "")


def _returned(root: ET.Element) -> str | None:
    """The text of the ``return`` element a successful CreateTags answers with."""
    for el in root.iter():
        if _local(el.tag) == "return":
            return el.text
    return None


def _tag_keys(ec2, resource_id: str) -> set[str]:
    pages = ec2.get_paginator("describe_tags").paginate(
        Filters=[{"Name": "resource-id", "Values": [resource_id]}])
    return {t["Key"] for page in pages for t in page["Tags"]}


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A SigV4 request dated 20 minutes before or after now, or 10 minutes ago, is refused with
    AuthFailure and tags nothing; the same request dated 3 minutes ago or now applies its tag.

    Reference: https://docs.aws.amazon.com/ec2/latest/devguide/errors-overview.html
    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-troubleshooting.html
    """
    ec2 = ctx.client("ec2")
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN")).get_frozen_credentials()
    url = ec2.meta.endpoint_url.rstrip("/") + "/"
    host = urllib.parse.urlsplit(url).netloc
    context = _ssl_context(ctx.http_verify)

    name = ctx.unique_name("sim2real-dated")
    opts = ec2.create_dhcp_options(
        DhcpConfigurations=[{"Key": "domain-name-servers", "Values": ["AmazonProvidedDNS"]}],
        TagSpecifications=[{"ResourceType": "dhcp-options",
                            "Tags": [{"Key": "sim2real", "Value": name}]}],
    )["DhcpOptions"]["DhcpOptionsId"]
    ctx.on_cleanup(lambda i=opts: _delete_dhcp_options(ec2, i))
    assert opts.startswith("dopt-"), f"CreateDhcpOptions returned id {opts!r}"
    _tag_when_visible(ec2, opts, "sim2real-ready", name)

    def tag_request(key: str) -> bytes:
        return urllib.parse.urlencode({
            "Action": "CreateTags", "Version": _API_VERSION, "ResourceId.1": opts,
            "Tag.1.Key": key, "Tag.1.Value": name,
        }).encode("utf-8")

    now = datetime.datetime.now(datetime.timezone.utc)
    refused = {}
    for key, when in (("sim2real-dated-past", now - _FAR), ("sim2real-dated-future", now + _FAR),
                      ("sim2real-dated-ten-ago", now - _NEAR_OUT)):
        body = tag_request(key)
        status, root = _post(url, _signed_headers(creds, ctx.region, host, body, when), body,
                             context)
        refused[key] = (status, _error(root))

    for key, when in (("sim2real-dated-three-ago", now - _NEAR_IN),
                      ("sim2real-dated-now", datetime.datetime.now(datetime.timezone.utc))):
        body = tag_request(key)
        status, root = _post(url, _signed_headers(creds, ctx.region, host, body, when), body,
                             context)
        got = (status, _returned(root))
        assert got == (200, "true"), f"request dated {when.isoformat()} answered {got!r}"

    expected = (401, ("AuthFailure", "AWS was not able to validate the provided access credentials"))
    for key, got in refused.items():
        assert got == expected, f"{key}: expected {expected!r}, got {got!r}"

    wanted = {"sim2real", "sim2real-ready", "sim2real-dated-three-ago", "sim2real-dated-now"}
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(5.0, min(120.0, left - 60.0)))
    keys = _tag_keys(ec2, opts)
    while not wanted <= keys and time.monotonic() < deadline:
        time.sleep(2)
        keys = _tag_keys(ec2, opts)
    assert wanted <= keys, f"admitted tags never appeared; tags read {sorted(keys)!r}"
    assert keys == wanted, f"a refused request applied a tag: tags read {sorted(keys)!r}"
    for _ in range(_SETTLE_READS):
        time.sleep(2)
        keys = _tag_keys(ec2, opts)
        assert keys == wanted, f"a refused request applied a tag later: tags read {sorted(keys)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
