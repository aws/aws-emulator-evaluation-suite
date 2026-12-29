"""issue-certificate-denied-by-identity-policy-audited-under-the-caller."""
from __future__ import annotations

import datetime
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "issue-certificate-denied-by-identity-policy-audited-under-the-caller"
GROUP = "audit-trail"
SERVICES = ["acm-pca", "cloudtrail"]

# CloudTrail delivers a management event to event history typically within 15 minutes.
_EVENT_HISTORY_WAIT_S = 1200.0
_GRANT = "issue-on-one-ca"
# A new access key is unknown to the endpoint for a few seconds.
_KEY_PENDING = frozenset({"InvalidClientTokenId", "UnrecognizedClientException"})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; any failure other than the named not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn, retry_on: frozenset, attempts: int = 10) -> tuple[str, str, str]:
    """(code, message, request id) of the error ``fn`` raises, retrying the codes in ``retry_on``
    with backoff; a success raises AssertionError."""
    pause = 1.0
    for attempt in range(attempts):
        try:
            result = fn()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] in retry_on and attempt < attempts - 1:
                time.sleep(pause)
                pause = min(pause * 2, 16.0)
                continue
            return err["Code"], err["Message"], exc.response["ResponseMetadata"]["RequestId"]
        raise AssertionError(f"IssueCertificate was expected to be refused but returned {result!r}")
    raise AssertionError("unreachable")


def _user(ctx, iam, policy):
    """A new IAM user with inline ``policy`` (or none), its ARN, access key id and acm-pca client."""
    name = ctx.unique_name("sim2real-xsvc-pca-")[:64]
    arn = iam.create_user(UserName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["User"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=name), "NoSuchEntity"))
    if policy is not None:
        iam.put_user_policy(UserName=name, PolicyName=_GRANT, PolicyDocument=policy)
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_user_policy(UserName=name, PolicyName=_GRANT), "NoSuchEntity"
        ))
    key = iam.create_access_key(UserName=name)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_access_key(UserName=name, AccessKeyId=key_id), "NoSuchEntity"
    ))
    client = ctx.client("acm-pca", creds={
        "aws_access_key_id": key_id, "aws_secret_access_key": key["SecretAccessKey"],
    })
    return name, arn, key_id, client


def _csr_pem(common_name: str) -> bytes:
    """A PEM certificate signing request for ``common_name`` over a fresh P-256 key."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .sign(key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM)


def _wait_cap(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 30.0))


def _events_for(ctx, trail, since, request_ids: set) -> dict:
    """IssueCertificate event history records keyed by requestID, once all ``request_ids`` show."""
    deadline = time.monotonic() + _wait_cap(ctx, _EVENT_HISTORY_WAIT_S)
    pause = 2.0
    found: dict = {}
    while True:
        kwargs = {
            "LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": "IssueCertificate"}],
            "StartTime": since,
        }
        while True:
            page = trail.lookup_events(**kwargs)
            for entry in page.get("Events", []):
                record = json.loads(entry["CloudTrailEvent"])
                if record.get("requestID") in request_ids:
                    found[record["requestID"]] = record
            token = page.get("NextToken")
            if not token:
                break
            kwargs["NextToken"] = token
        if set(found) == request_ids:
            return found
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"{len(request_ids - set(found))} of {len(request_ids)} IssueCertificate calls "
                f"never reached event history within {_EVENT_HISTORY_WAIT_S}s"
            )
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A user no policy allows acm-pca:IssueCertificate is refused with AccessDeniedException and
    event history records the denial under that user; a twin granted the call on the CA reaches the
    service (ResourceNotFoundException for the unknown CA), recorded under the twin.
    """
    trail = ctx.client("cloudtrail")
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    ca_arn = (
        f"arn:{partition}:acm-pca:{ctx.region}:{ctx.account}:certificate-authority/{uuid.uuid4()}"
    )
    denied_user, denied_arn, denied_key, as_denied = _user(ctx, iam, None)
    granted_user, granted_arn, granted_key, as_granted = _user(ctx, iam, json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "acm-pca:IssueCertificate",
                       "Resource": ca_arn}],
    }))

    csr = _csr_pem(ctx.unique_name("sim2real-xsvc-leaf-")[:64])
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    def issue(client):
        return lambda: client.issue_certificate(
            CertificateAuthorityArn=ca_arn, Csr=csr, SigningAlgorithm="SHA256WITHECDSA",
            Validity={"Value": 2, "Type": "DAYS"},
        )

    # The granted twin first: its grant has settled once the service answers past IAM.
    code2, message2, reached_id = _refused(
        issue(as_granted), _KEY_PENDING | {"AccessDeniedException"}
    )
    assert code2 == "ResourceNotFoundException", (
        f"the user granted IssueCertificate on the CA answered {code2!r}: {message2!r}"
    )
    assert message2 == "Could not find specified CA", f"the granted call reads {message2!r}"

    code, message, denied_id = _refused(issue(as_denied), _KEY_PENDING)
    assert code == "AccessDeniedException", f"the ungranted user's call answered {code!r}"
    expected = (
        f"User: {denied_arn} is not authorized to perform: acm-pca:IssueCertificate on resource: "
        f"{ca_arn} because no identity-based policy allows the acm-pca:IssueCertificate action"
    )
    assert message == expected, f"the denial reads {message!r}"

    records = _events_for(ctx, trail, since, {denied_id, reached_id})
    for rid, want_code, want_message, user, user_arn, key_id in (
        (denied_id, "AccessDenied", message, denied_user, denied_arn, denied_key),
        (reached_id, "ResourceNotFoundException", message2, granted_user, granted_arn,
         granted_key),
    ):
        record = records[rid]
        seen = {k: record.get(k) for k in (
            "eventSource", "eventName", "readOnly", "errorCode", "errorMessage", "awsRegion",
        )}
        assert seen == {
            "eventSource": "acm-pca.amazonaws.com", "eventName": "IssueCertificate",
            "readOnly": False, "errorCode": want_code, "errorMessage": want_message,
            "awsRegion": ctx.region,
        }, f"the {want_code} call's event carries {seen!r}"
        identity = record.get("userIdentity") or {}
        who = {k: identity.get(k) for k in ("type", "arn", "userName", "accessKeyId")}
        assert who == {"type": "IAMUser", "arn": user_arn, "userName": user,
                       "accessKeyId": key_id}, (
            f"the {want_code} event names a caller of type {who.get('type')!r}, "
            f"user name match {who.get('userName') == user}, key match "
            f"{who.get('accessKeyId') == key_id}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
