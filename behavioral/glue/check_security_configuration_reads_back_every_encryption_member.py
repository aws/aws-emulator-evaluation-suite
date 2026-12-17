"""security-configuration-reads-back-every-encryption-member."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'security-configuration-reads-back-every-encryption-member'
GROUP = 'encryption'
SERVICES = ['glue']


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _listed(glue, name: str) -> list[dict]:
    """Every GetSecurityConfigurations entry named ``name``, across all pages."""
    found: list[dict] = []
    kwargs: dict = {}
    for _ in range(50):
        resp = glue.get_security_configurations(**kwargs)
        found.extend(c for c in resp["SecurityConfigurations"] if c["Name"] == name)
        if not resp.get("NextToken"):
            return found
        kwargs["NextToken"] = resp["NextToken"]
    raise AssertionError("GetSecurityConfigurations kept returning a NextToken after 50 pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each encryption mode and key a security configuration is created with reads back unchanged,
    from both the single read and the account listing, and the name is gone once deleted.
    """
    glue = ctx.client("glue")
    kms = ctx.client("kms")

    s3_key = kms.create_key(Description="sim2real glue s3 encryption",
                            Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=s3_key: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))
    key_arn = re.compile(rf"^arn:aws:kms:{re.escape(ctx.region)}:{ctx.account}:key/"
                         r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
    assert key_arn.match(s3_key), "the first created key's ARN is not a key ARN in this account"
    other_key = kms.create_key(Description="sim2real glue logs and bookmarks encryption",
                               Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=other_key: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))
    assert key_arn.match(other_key), "the second created key's ARN is not a key ARN in this account"

    wanted = {
        "S3Encryption": [{"S3EncryptionMode": "SSE-KMS", "KmsKeyArn": s3_key}],
        "CloudWatchEncryption": {"CloudWatchEncryptionMode": "SSE-KMS", "KmsKeyArn": other_key},
        "JobBookmarksEncryption": {"JobBookmarksEncryptionMode": "CSE-KMS", "KmsKeyArn": other_key},
        "DataQualityEncryption": {"DataQualityEncryptionMode": "SSE-KMS", "KmsKeyArn": s3_key},
    }
    name = ctx.unique_name("sim2real-gluesec-")
    created = glue.create_security_configuration(Name=name, EncryptionConfiguration=wanted)
    ctx.on_cleanup(_teardown(lambda: glue.delete_security_configuration(Name=name),
                             "EntityNotFoundException"))
    assert created["Name"] == name, f"create answered name {created['Name']!r}"

    got = glue.get_security_configuration(Name=name)["SecurityConfiguration"]
    assert got["Name"] == name, f"the read named the configuration {got['Name']!r}"
    enc = got["EncryptionConfiguration"]
    for member, value in wanted.items():
        assert enc.get(member) == value, (
            f"{member} read back as {enc.get(member)!r}, created as {value!r}"
        )

    deadline = time.monotonic() + 60
    listed = _listed(glue, name)
    while len(listed) != 1 and time.monotonic() < deadline:
        time.sleep(2)
        listed = _listed(glue, name)
    assert len(listed) == 1, f"the listing held {len(listed)} entries named the configuration"
    assert listed[0]["EncryptionConfiguration"] == enc, (
        f"the listing's encryption configuration {listed[0]['EncryptionConfiguration']!r} differs "
        f"from the single read {enc!r}"
    )
    assert listed[0]["CreatedTimeStamp"] == got["CreatedTimeStamp"], (
        f"listing created at {listed[0]['CreatedTimeStamp']!r}, read {got['CreatedTimeStamp']!r}"
    )

    glue.delete_security_configuration(Name=name)
    gone = _refusal(lambda: glue.get_security_configuration(Name=name))
    assert gone == ("EntityNotFoundException", ""), (
        f"reading the deleted configuration answered {gone!r}"
    )
    deadline = time.monotonic() + 60
    remaining = _listed(glue, name)
    while remaining and time.monotonic() < deadline:
        time.sleep(2)
        remaining = _listed(glue, name)
    assert remaining == [], "the deleted configuration is still listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
