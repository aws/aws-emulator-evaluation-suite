"""route53-dnskey-query-rejected-with-nodata-before-a-key-signing-key-then-answered-with-signed-keys."""
from __future__ import annotations

import base64
import io
import json
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "route53-dnskey-query-rejected-with-nodata-before-a-key-signing-key-then-answered-with-signed-keys"
GROUP = "dns-data-plane"
SERVICES = ["route53"]

# The function forwards one DNS message over TCP and hands back whatever came back; it judges
# nothing, so every outcome reaches the check as data.
_FORWARDER = '''
import base64
import socket
import struct


def handler(event, context):
    try:
        addr = socket.gethostbyname(event["server"])
        wire = base64.b64decode(event["message"])
        conn = socket.create_connection((addr, 53), timeout=6)
        try:
            conn.settimeout(6)
            conn.sendall(struct.pack(">H", len(wire)) + wire)
            stream = conn.makefile("rb")
            head = stream.read(2)
            if len(head) != 2:
                return {"failure": "no length prefix in the reply"}
            size = struct.unpack(">H", head)[0]
            body = stream.read(size)
            if len(body) != size:
                return {"failure": "reply shorter than its length prefix"}
        finally:
            conn.close()
        return {"answer": base64.b64encode(body).decode()}
    except Exception as exc:
        return {"failure": f"{type(exc).__name__}: {exc}"}
'''

_LAMBDA_TRUST = json.dumps(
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

T_SOA, T_OPT, T_RRSIG, T_DNSKEY = 6, 41, 46, 48
FLAGS_KSK, FLAGS_ZSK = 257, 256
ECDSA_P256_SHA256 = 13
DO_BIT = 0x8000
_DNSSEC_FAILED = ("ACTION_NEEDED", "INTERNAL_FAILURE")
TAG = {"Key": "sim2real", "Value": "dnskey-signed-answer"}


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=180.0):
    """Delete the log group until several reads in a row no longer list it."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _wait_for(ctx, observe, accept, *, what, budget_s, final=lambda _seen: False):
    """Read until ``accept`` holds, for ``budget_s`` cut by a 90 s reserve, at least half of it."""
    left = ctx.time_left()
    limit = budget_s if left is None else max(1.0, min(budget_s, max(left - 90, left / 2)))
    stop = time.monotonic() + limit
    while True:
        seen = observe()
        if accept(seen):
            return seen
        if time.monotonic() >= stop:
            if limit < budget_s and not final(seen):
                raise TimeoutError(f"{what}: the run budget ended first; not graded")
            raise AssertionError(f"{what} did not happen within {limit:.0f}s; last read {seen!r}")
        time.sleep(2)


def _labels(name):
    return [p for p in name.rstrip(".").split(".") if p]


def _question(qid, name, qtype, *, dnssec_ok):
    """A non-recursive query with an EDNS(0) OPT record, its DO bit set only when asked."""
    header = struct.pack(">6H", qid, 0x0000, 1, 0, 0, 1)
    qname = b"".join(struct.pack("B", len(lab)) + lab.encode() for lab in _labels(name)) + b"\x00"
    opt = b"\x00" + struct.pack(">HHBBHH", T_OPT, 4096, 0, 0, DO_BIT if dnssec_ok else 0, 0)
    return header + qname + struct.pack(">HH", qtype, 1) + opt


def _name_at(buf, off):
    """The owner name starting at ``off`` (compression followed) and the offset just past it."""
    parts, resume, jumps = [], None, 0
    while True:
        length = buf[off]
        if length >= 0xC0:
            if resume is None:
                resume = off + 2
            off = ((length & 0x3F) << 8) | buf[off + 1]
            jumps += 1
            if jumps > 32:
                raise AssertionError("compression pointers in the reply loop")
            continue
        if length == 0:
            return ".".join(parts).lower(), (off + 1 if resume is None else resume)
        parts.append(buf[off + 1 : off + 1 + length].decode("ascii"))
        off += 1 + length


def _decode(buf):
    """Header bits and every resource record of each section, rdata kept as raw bytes."""
    qid, flags, qd, an, ns, ar = struct.unpack(">6H", buf[:12])
    off = 12
    for _ in range(qd):
        _, off = _name_at(buf, off)
        off += 4
    sections = []
    for count in (an, ns, ar):
        records = []
        for _ in range(count):
            owner, off = _name_at(buf, off)
            rtype, rclass, ttl, rdlen = struct.unpack(">HHIH", buf[off : off + 10])
            off += 10
            records.append(
                {
                    "owner": owner,
                    "type": rtype,
                    "class": rclass,
                    "ttl": ttl,
                    "rdata": buf[off : off + rdlen],
                    "rdata_at": off,
                }
            )
            off += rdlen
        sections.append(records)
    return {
        "id": qid,
        "qr": bool(flags & 0x8000),
        "aa": bool(flags & 0x0400),
        "tc": bool(flags & 0x0200),
        "rcode": flags & 0x000F,
        "answer": sections[0],
        "authority": sections[1],
        "additional": sections[2],
        "raw": buf,
    }


def _dnskey(rr):
    flags, protocol, algorithm = struct.unpack(">HBB", rr["rdata"][:4])
    return {"flags": flags, "protocol": protocol, "algorithm": algorithm, "key": rr["rdata"][4:]}


def _key_tag(rdata):
    """The RFC 4034 Appendix B key tag of a DNSKEY rdata."""
    acc = 0
    for i, octet in enumerate(rdata):
        acc += octet if i % 2 else octet << 8
    acc += (acc >> 16) & 0xFFFF
    return acc & 0xFFFF


def _rrsig(rr, buf):
    covered, algorithm, labels, original_ttl, expires, incepted, key_tag = struct.unpack(
        ">HBBIIIH", rr["rdata"][:18]
    )
    signer, _ = _name_at(buf, rr["rdata_at"] + 18)
    return {
        "covered": covered,
        "algorithm": algorithm,
        "labels": labels,
        "original_ttl": original_ttl,
        "expires": expires,
        "incepted": incepted,
        "key_tag": key_tag,
        "signer": signer,
    }


def _forwarder(ctx):
    """A function outside any VPC whose role carries only its trust policy."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role_name = ctx.unique_name("sim2real-r53key-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_LAMBDA_TRUST, Tags=[TAG]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-r53key-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("forward.py", _FORWARDER)
    for attempt in range(8):
        try:
            lam.create_function(
                FunctionName=fn,
                Runtime="python3.13",
                Handler="forward.handler",
                Role=role_arn,
                Code={"ZipFile": blob.getvalue()},
                Timeout=20,
                Tags={TAG["Key"]: TAG["Value"]},
            )
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM has propagated it.
            message = exc.response["Error"].get("Message", "")
            if "cannot be assumed" not in message or attempt == 7:
                raise
            time.sleep(min(3 * (attempt + 1), 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return lam, fn


def _query(ctx, lam, fn, server, message):
    """Send one DNS message to ``server`` through the function; every message sent is logged."""
    reply = None
    try:
        out = lam.invoke(
            FunctionName=fn,
            Payload=json.dumps({"server": server, "message": base64.b64encode(message).decode()}).encode(),
        )
        body = json.loads(out["Payload"].read())
        assert "FunctionError" not in out, f"the forwarding function errored: {body!r}"
        assert "answer" in body, f"{server} sent no DNS reply: {body.get('failure')!r}"
        reply = base64.b64decode(body["answer"])
    finally:
        ctx.dns_exchange(message, reply, vantage="function", service="route53")
    return _decode(reply)


def _signing_key(ctx, zone_id):
    """An ECC_NIST_P256 signing key whose policy lets Route 53 DNSSEC use it for this zone only."""
    # Route 53 accepts a DNSSEC key only from US East (N. Virginia).
    kms = ctx.client("kms", region="us-east-1")
    service = {"Service": "dnssec-route53.amazonaws.com"}
    scope = {
        "StringEquals": {"aws:SourceAccount": ctx.account},
        "ArnEquals": {"aws:SourceArn": f"arn:aws:route53:::hostedzone/{zone_id}"},
    }
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AccountAdministers",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "kms:*",
                "Resource": "*",
            },
            {
                "Sid": "ZoneSigning",
                "Effect": "Allow",
                "Principal": service,
                "Action": ["kms:DescribeKey", "kms:GetPublicKey", "kms:Sign"],
                "Resource": "*",
                "Condition": scope,
            },
            {
                "Sid": "ZoneSigningGrant",
                "Effect": "Allow",
                "Principal": service,
                "Action": "kms:CreateGrant",
                "Resource": "*",
                "Condition": {**scope, "Bool": {"kms:GrantIsForAWSResource": "true"}},
            },
        ],
    }
    key = kms.create_key(
        KeySpec="ECC_NIST_P256",
        KeyUsage="SIGN_VERIFY",
        Description="sim2real DNSSEC key-signing key source",
        Policy=json.dumps(policy),
        Tags=[{"TagKey": TAG["Key"], "TagValue": TAG["Value"]}],
    )["KeyMetadata"]
    ctx.on_cleanup(
        _teardown(
            lambda key_id=key["KeyId"]: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7),
            "NotFoundException",
        )
    )
    return key["Arn"]


def _unsign(r53, zone_id, ksk):
    """Stop signing, then deactivate and delete the key-signing key, each once its state allows."""
    try:
        if r53.get_dnssec(HostedZoneId=zone_id)["Status"]["ServeSignature"] == "SIGNING":
            r53.disable_hosted_zone_dnssec(HostedZoneId=zone_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchHostedZone":
            return
        raise
    deadline = time.monotonic() + 240
    while True:
        state = r53.get_dnssec(HostedZoneId=zone_id)
        signing = state["Status"]["ServeSignature"]
        status = {k["Name"]: k["Status"] for k in state["KeySigningKeys"]}.get(ksk)
        if status is None:
            return
        if status == "INACTIVE":
            r53.delete_key_signing_key(HostedZoneId=zone_id, Name=ksk)
            return
        if status == "ACTIVE" and signing == "NOT_SIGNING":
            r53.deactivate_key_signing_key(HostedZoneId=zone_id, Name=ksk)
        if time.monotonic() > deadline:
            raise AssertionError(f"key-signing key stuck at {status!r} while the zone is {signing!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A zone's name server answers DNSKEY at the apex with NODATA while the zone has no key-signing
    key; once signing is on it serves the KSK and a ZSK, and an RRSIG by the KSK over them only when
    the query sets the DO bit.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/dns-configuring-dnssec.html
    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/dns-configuring-dnssec-cmk-requirements.html
    Reference: https://www.rfc-editor.org/rfc/rfc4035#section-3.1.1
    """
    r53 = ctx.client("route53")
    apex = ctx.unique_name("sim2real-r53key-").lower().replace("_", "-") + ".example.test."
    made = r53.create_hosted_zone(
        Name=apex,
        CallerReference=ctx.unique_name("sim2real-r53key-ref-"),
        HostedZoneConfig={"PrivateZone": False, "Comment": "sim2real signed DNSKEY answer"},
    )
    zone_id = made["HostedZone"]["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda: r53.delete_hosted_zone(Id=zone_id), "NoSuchHostedZone"))
    r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id, AddTags=[TAG])
    apex_name = apex.rstrip(".").lower()
    server = r53.get_hosted_zone(Id=zone_id)["DelegationSet"]["NameServers"][0]

    _wait_for(
        ctx, lambda: r53.get_change(Id=made["ChangeInfo"]["Id"])["ChangeInfo"]["Status"],
        lambda s: s == "INSYNC", what="the zone creation reaching INSYNC", budget_s=240,
    )

    lam, fn = _forwarder(ctx)
    unsigned = _wait_for(
        ctx, lambda: _query(ctx, lam, fn, server, _question(0x4B01, apex, T_DNSKEY, dnssec_ok=True)),
        lambda r: r["rcode"] == 0 and r["aa"], what="an authoritative answer for the apex", budget_s=120,
    )
    assert unsigned["id"] == 0x4B01 and unsigned["qr"], f"the reply does not answer the query: id {unsigned['id']!r}"
    assert unsigned["answer"] == [], (
        f"a zone with no key-signing key answered DNSKEY with {[(r['owner'], r['type']) for r in unsigned['answer']]!r}"
    )
    soa = [r for r in unsigned["authority"] if r["type"] == T_SOA]
    assert [r["owner"] for r in soa] == [apex_name], (
        f"the NODATA reply's authority holds SOA owners {[r['owner'] for r in soa]!r}, expected the apex"
    )

    key_arn = _signing_key(ctx, zone_id)
    ksk = ctx.unique_name("sim2realksk")
    r53.create_key_signing_key(
        CallerReference=ctx.unique_name("sim2real-r53ksk-"),
        HostedZoneId=zone_id,
        KeyManagementServiceArn=key_arn,
        Name=ksk,
        Status="ACTIVE",
    )
    ctx.on_cleanup(lambda: _unsign(r53, zone_id, ksk))

    def ksk_state():
        return {k["Name"]: k for k in r53.get_dnssec(HostedZoneId=zone_id)["KeySigningKeys"]}

    keys = _wait_for(
        ctx, ksk_state, lambda k: k.get(ksk, {}).get("Status") == "ACTIVE",
        what="the key-signing key becoming ACTIVE", budget_s=300,
        final=lambda k: k.get(ksk, {}).get("Status") in _DNSSEC_FAILED,
    )
    created = keys[ksk]
    assert created["Flag"] == FLAGS_KSK and created["SigningAlgorithmType"] == ECDSA_P256_SHA256, (
        f"the key-signing key reports flag {created['Flag']!r} and algorithm {created['SigningAlgorithmType']!r}"
    )
    status = r53.get_dnssec(HostedZoneId=zone_id)["Status"]["ServeSignature"]
    assert status == "NOT_SIGNING", f"signing is {status!r} before it was enabled"
    r53.enable_hosted_zone_dnssec(HostedZoneId=zone_id)
    _wait_for(
        ctx, lambda: r53.get_dnssec(HostedZoneId=zone_id)["Status"]["ServeSignature"],
        lambda s: s == "SIGNING", what="the zone reaching SIGNING", budget_s=300,
        final=lambda s: s in _DNSSEC_FAILED,
    )

    def keyset_with_do():
        return _query(ctx, lam, fn, server, _question(0x4B02, apex, T_DNSKEY, dnssec_ok=True))

    signed = _wait_for(
        ctx, keyset_with_do,
        # The key set may be served before its signatures; the signed answer is the terminal state.
        lambda r: r["rcode"] == 0 and any(a["type"] == T_RRSIG for a in r["answer"]),
        what="the name server serving the signed apex DNSKEY set", budget_s=600,
    )
    assert signed["aa"] and not signed["tc"], f"expected a complete authoritative answer, aa={signed['aa']!r} tc={signed['tc']!r}"
    opt = [r for r in signed["additional"] if r["type"] == T_OPT]
    assert len(opt) == 1 and opt[0]["ttl"] & DO_BIT, (
        f"the reply's OPT records {[(r['type'], r['ttl']) for r in opt]!r} do not echo the DO bit"
    )
    dnskeys = [r for r in signed["answer"] if r["type"] == T_DNSKEY]
    assert {r["owner"] for r in dnskeys} == {apex_name} and {r["class"] for r in dnskeys} == {1}, (
        f"DNSKEY owners {sorted({r['owner'] for r in dnskeys})!r}, classes {sorted({r['class'] for r in dnskeys})!r}"
    )
    parsed = [_dnskey(r) for r in dnskeys]
    shape = sorted((k["flags"], k["protocol"], k["algorithm"]) for k in parsed)
    assert [k for k in shape if k[0] == FLAGS_KSK] == [(FLAGS_KSK, 3, ECDSA_P256_SHA256)], (
        f"the DNSKEY set (flags, protocol, algorithm) is {shape!r}; expected one KSK"
    )
    assert any(k == (FLAGS_ZSK, 3, ECDSA_P256_SHA256) for k in shape), (
        f"the DNSKEY set (flags, protocol, algorithm) is {shape!r}; expected a zone-signing key"
    )
    assert set(shape) <= {(FLAGS_KSK, 3, ECDSA_P256_SHA256), (FLAGS_ZSK, 3, ECDSA_P256_SHA256)}, (
        f"the DNSKEY set holds unexpected keys: {shape!r}"
    )
    served_ksk = next(r for r in dnskeys if _dnskey(r)["flags"] == FLAGS_KSK)
    assert base64.b64encode(_dnskey(served_ksk)["key"]).decode() == created["PublicKey"], (
        "the served KSK public key differs from the key-signing key's PublicKey"
    )
    assert _key_tag(served_ksk["rdata"]) == created["KeyTag"], (
        f"the served KSK has key tag {_key_tag(served_ksk['rdata'])!r}, the key-signing key {created['KeyTag']!r}"
    )

    sigs = [_rrsig(r, signed["raw"]) for r in signed["answer"] if r["type"] == T_RRSIG]
    assert sigs, f"a DO query got DNSKEY with no RRSIG; answer types {[r['type'] for r in signed['answer']]!r}"
    assert {s["covered"] for s in sigs} == {T_DNSKEY}, f"the RRSIGs cover types {sorted({s['covered'] for s in sigs})!r}"
    assert {(s["algorithm"], s["labels"], s["signer"]) for s in sigs} == {
        (ECDSA_P256_SHA256, len(_labels(apex)), apex_name)
    }, f"RRSIG (algorithm, labels, signer) are {sorted({(s['algorithm'], s['labels'], s['signer']) for s in sigs})!r}"
    assert {s["original_ttl"] for s in sigs} == {dnskeys[0]["ttl"]} and len({r["ttl"] for r in dnskeys}) == 1, (
        f"RRSIG original TTLs {sorted({s['original_ttl'] for s in sigs})!r}, DNSKEY TTLs {sorted({r['ttl'] for r in dnskeys})!r}"
    )
    assert created["KeyTag"] in {s["key_tag"] for s in sigs}, (
        f"no RRSIG over DNSKEY carries the KSK's key tag {created['KeyTag']!r}: {sorted(s['key_tag'] for s in sigs)!r}"
    )
    assert all(s["incepted"] < s["expires"] for s in sigs), f"an RRSIG expires before its inception: {sigs!r}"

    plain = _query(ctx, lam, fn, server, _question(0x4B03, apex, T_DNSKEY, dnssec_ok=False))
    assert plain["rcode"] == 0 and plain["aa"], f"the query without DO got rcode {plain['rcode']!r}, aa={plain['aa']!r}"
    plain_ksk = [r["rdata"] for r in plain["answer"] if r["type"] == T_DNSKEY and _dnskey(r)["flags"] == FLAGS_KSK]
    assert plain_ksk == [served_ksk["rdata"]], (
        f"the query without DO carried {len(plain_ksk)} KSK record(s), none or not the signing key's"
    )
    assert [r["type"] for r in plain["answer"] if r["type"] != T_DNSKEY] == [], (
        f"the query without DO carried extra answer types {[r['type'] for r in plain['answer']]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
