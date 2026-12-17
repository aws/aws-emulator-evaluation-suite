"""sigv2-hmacsha256-signed-create-put-get-are-served."""
from __future__ import annotations

import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

from botocore.auth import SigV2Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials

from behavioral_harness import tags

CHECK = "sigv2-hmacsha256-signed-create-put-get-are-served"
GROUP = "data-plane"
SERVICES = ["sdb"]

_NS = "{http://sdb.amazonaws.com/doc/2009-04-15/}"
#: Seconds between two writes, so the check never bursts mutating calls.
_PACE_S = 2.0


def _send(ctx, creds: Credentials, action: str, params: dict) -> tuple[int, str, dict]:
    """POST one SimpleDB query action signed with Signature Version 2 (HmacSHA256).

    Returns ``(status, body, the signed form fields)``.
    """
    url = ctx.service_url(f"https://sdb.{ctx.region}.amazonaws.com") + "/"
    request = AWSRequest(
        method="POST",
        url=url,
        data={"Action": action, "Version": "2009-04-15", **params},
        headers={"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"},
    )
    SigV2Auth(creds).add_auth(request)
    fields = dict(request.data)
    prepared = request.prepare()
    raw = urllib.request.Request(
        url, data=prepared.body.encode(), method="POST", headers=dict(prepared.headers)
    )
    try:
        with urllib.request.urlopen(raw, timeout=30) as resp:
            return resp.status, resp.read().decode(), fields
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode(errors="replace"), fields


def _served(answer: tuple[int, str, dict], what: str) -> ET.Element:
    status, body, _fields = answer
    assert status == 200, f"{what} signed with SigV2 was refused: HTTP {status}: {body[:400]}"
    return ET.fromstring(body)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """CreateDomain, PutAttributes and a consistent GetAttributes, each a form POST signed with
    Signature Version 2 and HmacSHA256, are served: the read returns the attribute the write stored.

    Reference: https://docs.aws.amazon.com/AmazonSimpleDB/latest/DeveloperGuide/HMACAuth.html
    """
    env = ctx.subprocess_env()
    creds = Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )
    sdb = ctx.client("sdb")
    domain = ctx.unique_name("sim2real-behav-sdbv2-")

    created = _send(ctx, creds, "CreateDomain", {"DomainName": domain})
    ctx.on_cleanup(lambda: (time.sleep(_PACE_S), sdb.delete_domain(DomainName=domain)))
    _served(created, "CreateDomain")
    fields = created[2]
    signing = (fields.get("SignatureVersion"), fields.get("SignatureMethod"))
    assert signing == ("2", "HmacSHA256"), f"the request was signed as {signing!r}"

    time.sleep(_PACE_S)
    _served(
        _send(
            ctx,
            creds,
            "PutAttributes",
            {
                "DomainName": domain,
                "ItemName": "item-1",
                "Attribute.1.Name": "colour",
                "Attribute.1.Value": "teal",
                "Attribute.1.Replace": "true",
            },
        ),
        "PutAttributes",
    )

    root = _served(
        _send(
            ctx,
            creds,
            "GetAttributes",
            {"DomainName": domain, "ItemName": "item-1", "ConsistentRead": "true"},
        ),
        "GetAttributes",
    )
    got = sorted(
        (a.findtext(f"{_NS}Name"), a.findtext(f"{_NS}Value"))
        for a in root.iter(f"{_NS}Attribute")
    )
    assert got == [("colour", "teal")], f"GetAttributes returned {got!r}, expected [('colour', 'teal')]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
