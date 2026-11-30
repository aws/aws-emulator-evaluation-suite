"""create-hybrid-ad-secret-with-wrong-key-names-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-hybrid-ad-secret-with-wrong-key-names-rejected"
GROUP = "hybrid-directory-secret"
SERVICES = ["ds", "secretsmanager"]

# Well-formed and never issued, so a secret that passes inspection stops at the assessment lookup.
_NO_SUCH_ASSESSMENT = "da-5e1f0c2a9b7d34e681"
_USER_KEY = "customerAdAdminDomainUsername"
_PASS_KEY = "customerAdAdminDomainPassword"
_ARN_PATTERN = r"^arn:aws:secretsmanager:[a-z0-9-]+:\d{12}:secret:[a-zA-Z0-9/_+=.@-]+-[a-zA-Z0-9]{6}$"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_RID_SUFFIX = re.compile(r" : RequestId: [0-9a-f-]{36}$")


def _drop_secret(sm, arn):
    """Delete the secret at once; only its absence counts as already gone."""
    def undo() -> None:
        try:
            sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return undo


def _hybrid_refusal(ds, secret_arn, marker):
    """(code, message less its request id) CreateHybridAD answered; an accepted directory is removed."""
    try:
        made = ds.create_hybrid_ad(
            SecretArn=secret_arn, AssessmentId=_NO_SUCH_ASSESSMENT,
            Tags=[{"Key": "sim2real", "Value": marker}],
        )
    except ClientError as exc:
        return (exc.response["Error"]["Code"],
                _RID_SUFFIX.sub("", exc.response["Error"].get("Message", "")))
    if made.get("DirectoryId"):
        ds.delete_directory(DirectoryId=made["DirectoryId"])
    raise AssertionError(f"CreateHybridAD accepted an unassessed request: {made!r}")


def _converge(read, ready, what):
    """Re-read until ``ready(value)`` holds, at most 30 reads 2 s apart; raises naming the last."""
    value = read()
    for _ in range(29):
        if ready(value):
            return value
        time.sleep(2)
        value = read()
    if ready(value):
        return value
    raise AssertionError(f"{what} never converged; last read {value!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateHybridAD reads the referenced secret's value and refuses one whose JSON keys are not the
    two documented credential keys; once a new current version carries them, the secret passes.

    Reference: https://docs.aws.amazon.com/directoryservice/latest/devguide/API_CreateHybridAD.html
    Reference: https://docs.aws.amazon.com/directoryservice/latest/admin-guide/create_hybrid_directory_prereqs.html
    """
    sm = ctx.client("secretsmanager")
    ds = ctx.client("ds")
    marker = ctx.unique_name("sim2real-xsvc-hybkeys-")

    created = sm.create_secret(
        Name=marker,
        SecretString=json.dumps({"username": "joinsvc", "password": "Not-A-Real-Pass-42!"}),
        Tags=[{"Key": "sim2real", "Value": marker}],
    )
    arn = created["ARN"]
    ctx.on_cleanup(_drop_secret(sm, arn))
    assert re.fullmatch(_ARN_PATTERN, arn), "CreateSecret returned an ARN not of the secret form"
    assert arn.split(":secret:")[1][: -len("-XXXXXX")] == marker, "the ARN does not carry the name"

    code, message = _hybrid_refusal(ds, arn, marker)
    expected = (
        "Unable to retrieve the secret due to a mismatched secret key. We require "
        f"'{_USER_KEY}' and '{_PASS_KEY}' to be set as the secret key."
    )
    assert (code, message) == ("ClientException", expected), (
        f"a secret keyed username/password gave {(code, message)!r}, expected the key mismatch"
    )

    fixed = sm.put_secret_value(
        SecretId=arn,
        SecretString=json.dumps({_USER_KEY: "joinsvc", _PASS_KEY: "Not-A-Real-Pass-42!"}),
    )
    assert re.fullmatch(_UUID, fixed["VersionId"]), "PutSecretValue returned a non-UUID VersionId"
    assert fixed["VersionId"] != created["VersionId"], "PutSecretValue reused the first VersionId"
    current = _converge(
        lambda: sm.get_secret_value(SecretId=arn),
        lambda r: r["VersionId"] == fixed["VersionId"], "AWSCURRENT moving to the new version",
    )
    keys = sorted(json.loads(current["SecretString"]))
    assert keys == sorted([_USER_KEY, _PASS_KEY]), f"current secret keys are {keys!r}"

    code, message = _converge(
        lambda: _hybrid_refusal(ds, arn, marker), lambda a: a[0] == "EntityDoesNotExistException",
        "CreateHybridAD reading the corrected secret",
    )
    assert (code, message) == (
        "EntityDoesNotExistException",
        f"Assessment Id {_NO_SUCH_ASSESSMENT} does not exist.",
    ), f"with the documented keys CreateHybridAD answered {(code, message)!r}, not the assessment lookup"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
