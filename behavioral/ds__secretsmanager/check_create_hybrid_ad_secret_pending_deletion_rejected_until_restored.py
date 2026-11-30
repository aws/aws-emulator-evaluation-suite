"""create-hybrid-ad-secret-pending-deletion-rejected-until-restored."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-hybrid-ad-secret-pending-deletion-rejected-until-restored"
GROUP = "hybrid-directory-secret"
SERVICES = ["ds", "secretsmanager"]

_UNISSUED_ASSESSMENT = "da-9a3f2e71c0b84d5e16"
_ARN_PATTERN = r"^arn:aws:secretsmanager:[a-z0-9-]+:\d{12}:secret:[a-zA-Z0-9/_+=.@-]+-[a-zA-Z0-9]{6}$"
_RID_SUFFIX = re.compile(r" : RequestId: [0-9a-f-]{36}$")
_ASSESSMENT_MISSING = (
    "EntityDoesNotExistException", f"Assessment Id {_UNISSUED_ASSESSMENT} does not exist."
)


def _remove_secret(sm, arn):
    """Restore the secret if it is scheduled for deletion, then delete it without recovery."""
    def undo() -> None:
        try:
            if "DeletedDate" in sm.describe_secret(SecretId=arn):
                sm.restore_secret(SecretId=arn)
            sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return undo


def _answer(ds, arn):
    """(code, message without its request id) of the refused CreateHybridAD; success is a failure."""
    try:
        out = ds.create_hybrid_ad(SecretArn=arn, AssessmentId=_UNISSUED_ASSESSMENT)
    except ClientError as exc:
        return (exc.response["Error"]["Code"],
                _RID_SUFFIX.sub("", exc.response["Error"].get("Message", "")))
    if out.get("DirectoryId"):
        ds.delete_directory(DirectoryId=out["DirectoryId"])
    raise AssertionError(f"CreateHybridAD returned a directory for an unissued assessment: {out!r}")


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


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateHybridAD cannot use a secret that is scheduled for deletion, and accepts it again
    as soon as RestoreSecret cancels the deletion.

    Reference: https://docs.aws.amazon.com/directoryservice/latest/devguide/API_CreateHybridAD.html
    Reference: https://docs.aws.amazon.com/secretsmanager/latest/userguide/manage_delete-restore-secret.html
    """
    sm = ctx.client("secretsmanager")
    ds = ctx.client("ds")
    name = ctx.unique_name("sim2real-xsvc-hybdel-")
    arn = sm.create_secret(
        Name=name,
        SecretString=json.dumps({"customerAdAdminDomainUsername": "domjoin",
                                 "customerAdAdminDomainPassword": "Dummy-Credential-19$"}),
        Tags=[{"Key": "sim2real", "Value": name}],
    )["ARN"]
    ctx.on_cleanup(_remove_secret(sm, arn))
    assert re.fullmatch(_ARN_PATTERN, arn), "CreateSecret returned an ARN not of the secret form"
    assert arn.split(":secret:")[1][: -len("-XXXXXX")] == name, "the ARN does not carry the name"

    code, message = _answer(ds, arn)
    assert (code, message) == _ASSESSMENT_MISSING, (
        f"a live, well-formed secret gave {(code, message)!r} instead of the assessment lookup"
    )

    sm.delete_secret(SecretId=arn, RecoveryWindowInDays=7)
    _converge(lambda: sm.describe_secret(SecretId=arn), lambda d: "DeletedDate" in d,
              "the secret's scheduled deletion")

    code, message = _converge(
        lambda: _answer(ds, arn), lambda a: a[0] == "ClientException",
        "CreateHybridAD seeing the scheduled deletion",
    )
    assert (code, message) == (
        "ClientException",
        "Customer does not have IAM permission(s) to access required Amazon Secrets Manager"
        " resources.",
    ), f"a secret scheduled for deletion gave {(code, message)!r}"

    sm.restore_secret(SecretId=arn)
    _converge(lambda: sm.describe_secret(SecretId=arn), lambda d: "DeletedDate" not in d,
              "RestoreSecret clearing the deletion date")

    code, message = _converge(
        lambda: _answer(ds, arn), lambda a: a[0] == "EntityDoesNotExistException",
        "CreateHybridAD seeing the restored secret",
    )
    assert (code, message) == _ASSESSMENT_MISSING, (
        f"after RestoreSecret CreateHybridAD still answered {(code, message)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
