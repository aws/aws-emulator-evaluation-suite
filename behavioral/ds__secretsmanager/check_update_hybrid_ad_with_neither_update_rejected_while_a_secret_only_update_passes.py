"""update-hybrid-ad-with-neither-update-rejected-while-a-secret-only-update-passes."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-hybrid-ad-with-neither-update-rejected-while-a-secret-only-update-passes"
GROUP = "hybrid-directory-update"
SERVICES = ["ds", "secretsmanager"]

# Matches the DirectoryId pattern but names no directory, so a valid request stops at the lookup.
_ABSENT_DIRECTORY = "d-9c3e71a04b"
_REQUEST_ID_TAIL = re.compile(r" : RequestId: [0-9a-f-]{36}$")


def _drop_secret(sm, arn):
    def undo() -> None:
        try:
            sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return undo


def _refusal(ds, **kwargs):
    """(code, message without its request id) of UpdateHybridAD; an accepted update raises."""
    try:
        resp = ds.update_hybrid_ad(DirectoryId=_ABSENT_DIRECTORY, **kwargs)
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], _REQUEST_ID_TAIL.sub("", err.get("Message", ""))
    raise AssertionError(f"UpdateHybridAD accepted an update to an absent directory: {resp!r}")


def _versions(sm, arn):
    found, token = {}, None
    while True:
        page = sm.list_secret_version_ids(SecretId=arn, **({"NextToken": token} if token else {}))
        found.update({v["VersionId"]: sorted(v["VersionStages"]) for v in page["Versions"]})
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateHybridAD with neither update is refused before the directory lookup; a secret ARN
    alone, without SelfManagedInstancesSettings, is a complete request and leaves the secret as is.

    Reference: https://docs.aws.amazon.com/directoryservice/latest/devguide/API_UpdateHybridAD.html
    """
    sm = ctx.client("secretsmanager")
    ds = ctx.client("ds")
    name = ctx.unique_name("hybupd-")

    created = sm.create_secret(
        Name=name,
        SecretString=json.dumps({
            "customerAdAdminDomainUsername": "domainjoin",
            "customerAdAdminDomainPassword": "Sample-Passw0rd-62!",
        }),
        Tags=[{"Key": "check", "Value": name}],
    )
    arn = created["ARN"]
    ctx.on_cleanup(_drop_secret(sm, arn))

    lookup_miss = ("DirectoryDoesNotExistException",
                   f"Directory: '{_ABSENT_DIRECTORY}' does not exist.")
    secret_only = _refusal(ds, HybridAdministratorAccountUpdate={"SecretArn": arn})
    assert secret_only == lookup_miss, (
        f"a secret-only update reached {secret_only!r}, not the directory lookup"
    )

    empty = _refusal(ds)
    assert empty == (
        "InvalidParameterException",
        "Unable to update directory %s. Please provide the required Secret ARN or instance updates.",
    ), f"an update naming neither the secret nor instances gave {empty!r}"

    assert _versions(sm, arn) == {created["VersionId"]: ["AWSCURRENT"]}, (
        f"the referenced secret's versions changed to {_versions(sm, arn)!r}"
    )

    restored = _refusal(ds, HybridAdministratorAccountUpdate={"SecretArn": arn})
    assert restored == lookup_miss, (
        f"the secret-only update repeated after the refusal gave {restored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
