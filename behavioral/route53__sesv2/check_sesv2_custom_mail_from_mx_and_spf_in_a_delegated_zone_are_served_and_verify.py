"""sesv2-custom-mail-from-mx-and-spf-in-a-delegated-zone-are-served-and-verify."""

from __future__ import annotations

import base64
import io
import json
import secrets
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sesv2-custom-mail-from-mx-and-spf-in-a-delegated-zone-are-served-and-verify"
GROUP = "identity-dns-records"
SERVICES = ["route53", "sesv2"]

_BASELINE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_SCENARIO = "sesv2-mailfrom-dns"
_TTL = 60
_QTYPES = {"MX": 15, "SOA": 6, "CNAME": 5, "TXT": 16}

_RELAY_SRC = r"""
import base64
import socket


def _read(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed after %d of %d bytes" % (len(buf), n))
        buf += chunk
    return buf


def handler(event, context):
    try:
        msg = base64.b64decode(event["query"])
        sock = socket.create_connection((event["server"], 53), timeout=5)
        try:
            sock.settimeout(5)
            sock.sendall(len(msg).to_bytes(2, "big") + msg)
            size = int.from_bytes(_read(sock, 2), "big")
            reply = _read(sock, size)
        finally:
            sock.close()
        return {"ok": True, "reply": base64.b64encode(reply).decode()}
    except Exception as exc:
        return {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc)}
"""

_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_records(r53, zone_id, rrsets) -> None:
    """Delete the record sets in one batch; a batch whose records are all gone is tolerated."""
    try:
        r53.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": r} for r in rrsets]},
        )
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] == "InvalidChangeBatch" and "but it was not found" in err["Message"]:
            return
        raise


def _publish(ctx, r53, zone_id, rrsets) -> None:
    """Create the record sets, register their deletion first, and wait until the change is INSYNC."""
    change = r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [{"Action": "CREATE", "ResourceRecordSet": r} for r in rrsets]},
    )["ChangeInfo"]["Id"]
    ctx.on_cleanup(lambda: _delete_records(r53, zone_id, rrsets))
    r53.get_waiter("resource_record_sets_changed").wait(
        Id=change, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _baseline_zone(r53):
    """(zone id, apex name with the trailing dot, name servers) of the tagged public zone."""
    for page in r53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zone_id = zone["Id"].rsplit("/", 1)[-1]
            found = r53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id)[
                "ResourceTagSet"
            ]["Tags"]
            if _BASELINE_TAG in found:
                servers = r53.get_hosted_zone(Id=zone_id)["DelegationSet"]["NameServers"]
                return zone_id, zone["Name"], servers
    raise AssertionError(
        "no public hosted zone carries the DNS baseline tag, so the account has no delegated domain"
    )


def _zip(src: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", src)
    return buf.getvalue()


def _vantage(ctx):
    """A function outside any VPC whose role holds only a trust policy; returns its name."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")

    role = ctx.unique_name("sim2real-sesdns-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=_TRUST,
        Description="sim2real relay role",
        Tags=[{"Key": "sim2real", "Value": _SCENARIO}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-sesdns-fn-")
    # A new role is not assumable at once and no read reports when it is, so the first use retries.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn,
                Runtime="python3.12",
                Role=role_arn,
                Handler="index.handler",
                Code={"ZipFile": _zip(_RELAY_SRC)},
                Timeout=30,
                MemorySize=128,
                Tags={"sim2real": _SCENARIO},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (
                err["Code"] != "InvalidParameterValueException"
                or "cannot be assumed" not in err["Message"]
                or attempt == 9
            ):
                raise
            time.sleep(min(2**attempt, 15))
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return fn


def _query(name: str, qtype: str) -> tuple[int, bytes]:
    """A query for ``name`` with recursion not desired: (transaction id, message)."""
    qid = secrets.randbits(16)
    qname = (
        b"".join(
            bytes([len(label)]) + label.encode("ascii") for label in name.rstrip(".").split(".")
        )
        + b"\x00"
    )
    return qid, struct.pack(">HHHHHH", qid, 0, 1, 0, 0, 0) + qname + struct.pack(
        ">HH", _QTYPES[qtype], 1
    )


def _name_at(msg: bytes, off: int) -> tuple[str, int]:
    """The domain name at ``off`` (compression pointers followed) and the offset after it."""
    labels, after, hops = [], None, 0
    while True:
        size = msg[off]
        if size & 0xC0 == 0xC0:
            if after is None:
                after = off + 2
            off = ((size & 0x3F) << 8) | msg[off + 1]
            hops += 1
            assert hops < 32, "a DNS name compression pointer loops"
            continue
        if size == 0:
            return ".".join(labels).lower() + ".", (off + 1 if after is None else after)
        labels.append(msg[off + 1 : off + 1 + size].decode("latin-1"))
        off += 1 + size


def _rdata(msg: bytes, rtype: int, off: int, size: int):
    """The record data as a comparable value: a name, (preference, name) or a tuple of strings."""
    if rtype == 5:
        return _name_at(msg, off)[0]
    if rtype == 15:
        return struct.unpack(">H", msg[off : off + 2])[0], _name_at(msg, off + 2)[0]
    if rtype == 16:
        strings, pos = [], off
        while pos < off + size:
            strings.append(msg[pos + 1 : pos + 1 + msg[pos]].decode("latin-1"))
            pos += 1 + msg[pos]
        return tuple(strings)
    return None


def _records(msg: bytes, off: int, count: int) -> tuple[list[dict], int]:
    out = []
    for _ in range(count):
        name, off = _name_at(msg, off)
        rtype, _cls, ttl, size = struct.unpack(">HHIH", msg[off : off + 10])
        off += 10
        out.append({"name": name, "type": rtype, "ttl": ttl, "data": _rdata(msg, rtype, off, size)})
        off += size
    return out, off


def _parse(msg: bytes) -> dict:
    qid, flags, qd, an, ns, _ar = struct.unpack(">HHHHHH", msg[:12])
    off = 12
    questions = []
    for _ in range(qd):
        name, off = _name_at(msg, off)
        qtype, qclass = struct.unpack(">HH", msg[off : off + 4])
        off += 4
        questions.append((name, qtype, qclass))
    answers, off = _records(msg, off, an)
    authority, _ = _records(msg, off, ns)
    return {
        "id": qid,
        "authoritative": bool(flags & 0x400),
        "rcode": flags & 0xF,
        "questions": questions,
        "answers": answers,
        "authority": authority,
    }


def _ask(ctx, lam, fn: str, server: str, name: str, qtype: str) -> dict:
    """One query sent from the function to ``server``; every query is logged, answered or not."""
    qid, query = _query(name, qtype)
    reply = None
    try:
        resp = lam.invoke(
            FunctionName=fn,
            Payload=json.dumps(
                {"query": base64.b64encode(query).decode(), "server": server}
            ).encode(),
        )
        body = json.loads(resp["Payload"].read())
        assert "FunctionError" not in resp, f"the relay function failed to run: {body!r}"
        assert body["ok"], f"the relay could not exchange the query for {name!r}: {body['error']!r}"
        reply = base64.b64decode(body["reply"])
    finally:
        ctx.dns_exchange(query, reply, vantage="function", service="route53")
    parsed = _parse(reply)
    assert parsed["id"] == qid, f"reply id {parsed['id']} answers another query than {qid}"
    assert parsed["questions"] == [(name.lower(), _QTYPES[qtype], 1)], (
        f"the question was not echoed: {parsed['questions']!r}"
    )
    return parsed


def _await_status(read, want: str, what: str, budget_s: float):
    """Poll ``read()`` until ``want`` or FAILED, within ``budget_s``; TEMPORARY_FAILURE is retried."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        last = read()
        if last == want:
            return last
        assert last != "FAILED", f"{what} ended as {last!r}"
        assert time.monotonic() < deadline, (
            f"{what} was {last!r} after {budget_s}s, expected {want!r}"
        )
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


@tags(
    "axis:happy-path",
    "cap:c2",
    "cap:c4",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
    "requires:dns-baseline",
)
def run(ctx) -> None:
    """A custom MAIL FROM subdomain whose MX points at the regional SES feedback host and whose TXT
    holds the SES SPF policy is served exactly so by the zone's name server, and its MAIL FROM
    status becomes SUCCESS.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/mail-from.html
    """
    ses = ctx.client("sesv2")
    r53 = ctx.client("route53")
    lam = ctx.client("lambda")
    zone_id, apex, servers = _baseline_zone(r53)
    server = servers[0]

    domain = f"{ctx.unique_name('sim2real-sesdns-')}.{apex.rstrip('.')}".lower()
    ses.create_email_identity(EmailIdentity=domain, Tags=[{"Key": "sim2real", "Value": _SCENARIO}])
    ctx.on_cleanup(
        _teardown(lambda: ses.delete_email_identity(EmailIdentity=domain), "NotFoundException")
    )
    mail_from = f"mail.{domain}"
    ses.put_email_identity_mail_from_attributes(
        EmailIdentity=domain, MailFromDomain=mail_from, BehaviorOnMxFailure="USE_DEFAULT_VALUE"
    )
    fn = _vantage(ctx)

    mx_target = f"feedback-smtp.{ctx.region}.amazonses.com"
    spf = "v=spf1 include:amazonses.com ~all"
    rrsets = [
        {
            "Name": f"{mail_from}.",
            "Type": "MX",
            "TTL": _TTL,
            "ResourceRecords": [{"Value": f"10 {mx_target}"}],
        },
        {
            "Name": f"{mail_from}.",
            "Type": "TXT",
            "TTL": _TTL,
            "ResourceRecords": [{"Value": f'"{spf}"'}],
        },
    ]
    _publish(ctx, r53, zone_id, rrsets)

    txt = _ask(ctx, lam, fn, server, f"{mail_from}.", "TXT")
    assert txt["rcode"] == 0 and txt["authoritative"], (
        f"the TXT query was not answered authoritatively: rcode {txt['rcode']}"
    )
    assert [(a["name"], a["type"], a["ttl"], a["data"]) for a in txt["answers"]] == [
        (f"{mail_from}.", 16, _TTL, (spf,))
    ], f"the TXT answer was {txt['answers']!r}"
    mx = _ask(ctx, lam, fn, server, f"{mail_from}.", "MX")
    assert [(a["name"], a["type"], a["ttl"], a["data"]) for a in mx["answers"]] == [
        (f"{mail_from}.", 15, _TTL, (10, f"{mx_target}."))
    ], f"the MX answer was {mx['answers']!r}"

    def mail_from_status():
        return ses.get_email_identity(EmailIdentity=domain)["MailFromAttributes"][
            "MailFromDomainStatus"
        ]

    left = ctx.time_left()
    budget = 900.0 if left is None else min(900.0, max(60.0, left - 120.0))
    _await_status(
        mail_from_status, "SUCCESS", "the MAIL FROM status after its records were published", budget
    )
    attrs = ses.get_email_identity(EmailIdentity=domain)["MailFromAttributes"]
    assert (
        attrs["MailFromDomain"] == mail_from and attrs["BehaviorOnMxFailure"] == "USE_DEFAULT_VALUE"
    ), f"the MAIL FROM attributes changed: {attrs!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
