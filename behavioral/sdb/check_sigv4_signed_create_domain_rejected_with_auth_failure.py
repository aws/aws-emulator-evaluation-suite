"""sigv4-signed-create-domain-rejected-with-auth-failure."""
from __future__ import annotations

import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sigv4-signed-create-domain-rejected-with-auth-failure"
GROUP = "error-semantics"
SERVICES = ["sdb"]

#: Seconds between two writes, so the check never bursts mutating calls.
_PACE_S = 2.0
_WANT = (
    "AuthFailure",
    "AWS was not able to authenticate the request: access credentials are missing",
    401,
)
_MISSING = ("NoSuchDomain", "The specified domain does not exist.")


def _send_v4(ctx, creds: Credentials, service: str, params: dict) -> tuple[int, str]:
    """POST one query action to ``service`` signed with Signature Version 4 in the Authorization header."""
    url = ctx.service_url(f"https://{service}.{ctx.region}.amazonaws.com") + "/"
    request = AWSRequest(
        method="POST",
        url=url,
        data=params,
        headers={"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"},
    )
    SigV4Auth(creds, service, ctx.region).add_auth(request)
    prepared = request.prepare()
    raw = urllib.request.Request(
        url, data=prepared.body.encode(), method="POST", headers=dict(prepared.headers)
    )
    try:
        with urllib.request.urlopen(raw, timeout=30) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode(errors="replace")


def _drop(sdb, domain: str) -> None:
    time.sleep(_PACE_S)
    sdb.delete_domain(DomainName=domain)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CreateDomain signed with Signature Version 4 in the Authorization header, with no
    SignatureVersion form fields, is refused with AuthFailure and HTTP 401 and creates no domain,
    while the same signer's STS GetCallerIdentity is served."""
    env = ctx.subprocess_env()
    creds = Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )
    status, body = _send_v4(
        ctx, creds, "sts", {"Action": "GetCallerIdentity", "Version": "2011-06-15"}
    )
    assert status == 200 and f"<Account>{ctx.account}</Account>" in body, (
        f"STS GetCallerIdentity signed with SigV4 was not served for {ctx.account}: "
        f"HTTP {status}: {body[:400]}"
    )

    sdb = ctx.client("sdb")
    domain = ctx.unique_name("sim2real-behav-sdbv4-")
    ctx.on_cleanup(lambda: _drop(sdb, domain))
    status, body = _send_v4(
        ctx,
        creds,
        "sdb",
        {"Action": "CreateDomain", "Version": "2009-04-15", "DomainName": domain},
    )
    assert status != 200, f"CreateDomain signed with SigV4 was served: {body[:400]}"
    error = ET.fromstring(body).find("Errors/Error")
    assert error is not None, f"HTTP {status} carried no Errors/Error element: {body[:400]}"
    got = (error.findtext("Code"), error.findtext("Message"), status)
    assert got == _WANT, f"expected {_WANT!r}, got {got!r}"

    try:
        meta = sdb.domain_metadata(DomainName=domain)
    except ClientError as exc:
        missing = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"the refused CreateDomain created {domain}: {meta!r}")
    assert missing == _MISSING, f"DomainMetadata on the refused domain gave {missing!r}, expected {_MISSING!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
