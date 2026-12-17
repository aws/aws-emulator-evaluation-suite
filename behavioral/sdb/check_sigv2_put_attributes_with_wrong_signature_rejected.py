"""sigv2-put-attributes-with-wrong-signature-rejected."""
from __future__ import annotations

import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

from botocore.auth import SigV2Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials

from behavioral_harness import tags

CHECK = "sigv2-put-attributes-with-wrong-signature-rejected"
GROUP = "error-semantics"
SERVICES = ["sdb"]

_NS = "{http://sdb.amazonaws.com/doc/2009-04-15/}"
#: Seconds between two writes, so the check never bursts mutating calls.
_PACE_S = 2.0
_WANT = (
    "SignatureDoesNotMatch",
    "The request signature we calculated does not match the signature you provided. Check your AWS"
    " Secret Access Key and signing method. Consult the service documentation for details.",
    403,
)


def _send(ctx, creds: Credentials, action: str, params: dict) -> tuple[int, str]:
    """POST one SimpleDB query action signed with Signature Version 2 (HmacSHA256) by ``creds``."""
    url = ctx.service_url(f"https://sdb.{ctx.region}.amazonaws.com") + "/"
    request = AWSRequest(
        method="POST",
        url=url,
        data={"Action": action, "Version": "2009-04-15", **params},
        headers={"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"},
    )
    SigV2Auth(creds).add_auth(request)
    prepared = request.prepare()
    raw = urllib.request.Request(
        url, data=prepared.body.encode(), method="POST", headers=dict(prepared.headers)
    )
    try:
        with urllib.request.urlopen(raw, timeout=30) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode(errors="replace")


def _attributes(sdb, domain: str) -> list:
    item = sdb.get_attributes(DomainName=domain, ItemName="item-1", ConsistentRead=True)
    return sorted((a["Name"], a["Value"]) for a in item.get("Attributes", []))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A PutAttributes signed with Signature Version 2 under the wrong secret key is refused with
    SignatureDoesNotMatch and HTTP 403 and writes nothing, while the same request signed with the right key is
    served and its attribute reads back.

    Reference: https://docs.aws.amazon.com/AmazonSimpleDB/latest/DeveloperGuide/HMACAuth.html
    """
    env = ctx.subprocess_env()
    good = Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )
    wrong = Credentials(
        env["AWS_ACCESS_KEY_ID"], "x" + env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )
    sdb = ctx.client("sdb")
    domain = ctx.unique_name("sim2real-behav-sdbsig-")
    sdb.create_domain(DomainName=domain)
    ctx.on_cleanup(lambda: (time.sleep(_PACE_S), sdb.delete_domain(DomainName=domain)))
    put = {
        "DomainName": domain,
        "ItemName": "item-1",
        "Attribute.1.Name": "colour",
        "Attribute.1.Value": "teal",
        "Attribute.1.Replace": "true",
    }

    time.sleep(_PACE_S)
    status, body = _send(ctx, wrong, "PutAttributes", put)
    assert status != 200, f"PutAttributes with a wrong SigV2 signature was served: {body[:400]}"
    error = ET.fromstring(body).find("Errors/Error")
    assert error is not None, f"HTTP {status} carried no Errors/Error element: {body[:400]}"
    got = (error.findtext("Code"), error.findtext("Message"), status)
    assert got == _WANT, f"expected {_WANT!r}, got {got!r}"
    left = _attributes(sdb, domain)
    assert left == [], f"the refused PutAttributes wrote {left!r}"

    time.sleep(_PACE_S)
    status, body = _send(ctx, good, "PutAttributes", put)
    assert status == 200, f"PutAttributes with the right SigV2 signature was refused: HTTP {status}: {body[:400]}"
    stored = _attributes(sdb, domain)
    assert stored == [("colour", "teal")], f"after the served PutAttributes the item holds {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
