"""sigv2-hmacsha1-signed-create-put-get-are-served."""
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

CHECK = "sigv2-hmacsha1-signed-create-put-get-are-served"
GROUP = "data-plane"
SERVICES = ["sdb"]

_NS = "{http://sdb.amazonaws.com/doc/2009-04-15/}"
#: Seconds between two writes, so the check never bursts mutating calls.
_PACE_S = 2.0


def _send(ctx, env: dict, secret: str, action: str, params: dict) -> tuple[int, str]:
    """POST one SimpleDB query action signed with Signature Version 2 and HmacSHA1 by ``secret``."""
    url = ctx.service_url(f"https://sdb.{ctx.region}.amazonaws.com") + "/"
    parts = urllib.parse.urlsplit(url)
    fields = {
        "Action": action,
        "Version": "2009-04-15",
        "AWSAccessKeyId": env["AWS_ACCESS_KEY_ID"],
        "SignatureVersion": "2",
        "SignatureMethod": "HmacSHA1",
        "Timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        **params,
    }
    if env.get("AWS_SESSION_TOKEN"):
        fields["SecurityToken"] = env["AWS_SESSION_TOKEN"]
    query = "&".join(
        f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(str(v), safe='-_.~')}"
        for k, v in sorted(fields.items())
    )
    to_sign = f"POST\n{parts.netloc.lower()}\n{parts.path or '/'}\n{query}"
    digest = hmac.new(secret.encode(), to_sign.encode(), hashlib.sha1).digest()
    signature = urllib.parse.quote(base64.b64encode(digest).decode(), safe="-_.~")
    raw = urllib.request.Request(
        url,
        data=f"{query}&Signature={signature}".encode(),
        method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"},
    )
    try:
        with urllib.request.urlopen(raw, timeout=30) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode(errors="replace")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """CreateDomain, PutAttributes and a consistent GetAttributes, each a form POST signed with
    Signature Version 2 and SignatureMethod HmacSHA1, are served: the read returns the attribute
    the write stored.

    Reference: https://docs.aws.amazon.com/AmazonSimpleDB/latest/DeveloperGuide/HMACAuth.html
    """
    env = ctx.subprocess_env()
    secret = env["AWS_SECRET_ACCESS_KEY"]
    sdb = ctx.client("sdb")
    domain = ctx.unique_name("sim2real-behav-sdbsha1-")
    ctx.on_cleanup(lambda: (time.sleep(_PACE_S), sdb.delete_domain(DomainName=domain)))

    status, body = _send(ctx, env, secret, "CreateDomain", {"DomainName": domain})
    assert status == 200, f"CreateDomain signed with HmacSHA1 was refused: HTTP {status}: {body[:400]}"

    time.sleep(_PACE_S)
    put = {
        "DomainName": domain,
        "ItemName": "item-1",
        "Attribute.1.Name": "colour",
        "Attribute.1.Value": "teal",
        "Attribute.1.Replace": "true",
    }
    status, body = _send(ctx, env, secret, "PutAttributes", put)
    assert status == 200, f"PutAttributes signed with HmacSHA1 was refused: HTTP {status}: {body[:400]}"

    status, body = _send(
        ctx, env, secret, "GetAttributes",
        {"DomainName": domain, "ItemName": "item-1", "ConsistentRead": "true"},
    )
    assert status == 200, f"GetAttributes signed with HmacSHA1 was refused: HTTP {status}: {body[:400]}"
    got = sorted(
        (a.findtext(f"{_NS}Name"), a.findtext(f"{_NS}Value"))
        for a in ET.fromstring(body).iter(f"{_NS}Attribute")
    )
    assert got == [("colour", "teal")], f"GetAttributes returned {got!r}, expected [('colour', 'teal')]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
