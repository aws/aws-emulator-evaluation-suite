"""sigv2-hmacsha1-delete-attributes-with-wrong-signature-rejected."""
from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

from behavioral_harness import tags

CHECK = "sigv2-hmacsha1-delete-attributes-with-wrong-signature-rejected"
GROUP = "error-semantics"
SERVICES = ["sdb"]

#: Seconds between two writes, so the check never bursts mutating calls.
_GAP_S = 2.0
_REFUSAL = (
    403,
    "SignatureDoesNotMatch",
    "The request signature we calculated does not match the signature you provided. Check your AWS"
    " Secret Access Key and signing method. Consult the service documentation for details.",
)


def _hmac_sha1_post(ctx, env: dict, key: str, fields: dict) -> tuple[int, bytes]:
    """Send ``fields`` as a SigV2 HmacSHA1 form POST whose signature is computed with ``key``."""
    endpoint = ctx.service_url(f"https://sdb.{ctx.region}.amazonaws.com")
    host = urllib.parse.urlsplit(endpoint).netloc.lower()
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    signed = dict(
        fields,
        Version="2009-04-15",
        AWSAccessKeyId=env["AWS_ACCESS_KEY_ID"],
        SignatureVersion="2",
        SignatureMethod="HmacSHA1",
        Timestamp=stamp,
    )
    token = env.get("AWS_SESSION_TOKEN")
    if token:
        signed["SecurityToken"] = token
    canonical = urllib.parse.urlencode(sorted(signed.items()), quote_via=urllib.parse.quote, safe="-_.~")
    mac = hmac.new(key.encode(), f"POST\n{host}\n/\n{canonical}".encode(), hashlib.sha1)
    form = canonical + "&" + urllib.parse.urlencode({"Signature": base64.b64encode(mac.digest())})
    request = urllib.request.Request(
        endpoint + "/",
        data=form.encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"},
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as answer:
            return answer.status, answer.read()
    except urllib.error.HTTPError as refused:
        return refused.code, refused.read()


def _sizes(sdb, domain: str, item: str) -> list:
    """The values ``item`` holds, read consistently."""
    found = sdb.get_attributes(DomainName=domain, ItemName=item, ConsistentRead=True)
    return sorted(pair["Value"] for pair in found.get("Attributes", []) if pair["Name"] == "size")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A DeleteAttributes signed with Signature Version 2 and HmacSHA1 under the wrong secret key is
    refused with SignatureDoesNotMatch and HTTP 403 and the item keeps its values, while the same
    deletion signed with the right key is served and empties the item.

    Reference: https://docs.aws.amazon.com/AmazonSimpleDB/latest/DeveloperGuide/HMACAuth.html
    """
    env = ctx.subprocess_env()
    sdb = ctx.client("sdb")
    domain = ctx.unique_name("sim2real-behav-sdbsha1del-")
    sdb.create_domain(DomainName=domain)
    ctx.on_cleanup(lambda: (time.sleep(_GAP_S), sdb.delete_domain(DomainName=domain)))
    time.sleep(_GAP_S)
    sdb.put_attributes(
        DomainName=domain,
        ItemName="crate-7",
        Attributes=[{"Name": "size", "Value": v} for v in ("large", "small")],
    )
    assert _sizes(sdb, domain, "crate-7") == ["large", "small"], "the seeded item did not read back"
    deletion = {"Action": "DeleteAttributes", "DomainName": domain, "ItemName": "crate-7"}

    time.sleep(_GAP_S)
    status, raw = _hmac_sha1_post(ctx, env, env["AWS_SECRET_ACCESS_KEY"][::-1], deletion)
    assert status != 200, f"a DeleteAttributes signed with the wrong key was served: {raw[:300]!r}"
    detail = ET.fromstring(raw).find("Errors/Error")
    assert detail is not None, f"the {status} answer names no error: {raw[:300]!r}"
    refusal = (status, detail.findtext("Code"), detail.findtext("Message"))
    assert refusal == _REFUSAL, f"the wrong-key deletion was answered {refusal!r}, not {_REFUSAL!r}"
    kept = _sizes(sdb, domain, "crate-7")
    assert kept == ["large", "small"], f"the refused deletion still changed the item to {kept!r}"

    time.sleep(_GAP_S)
    status, raw = _hmac_sha1_post(ctx, env, env["AWS_SECRET_ACCESS_KEY"], deletion)
    assert status == 200, f"the right-key deletion was answered HTTP {status}: {raw[:300]!r}"
    left = _sizes(sdb, domain, "crate-7")
    assert left == [], f"the served deletion left {left!r} on the item"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
