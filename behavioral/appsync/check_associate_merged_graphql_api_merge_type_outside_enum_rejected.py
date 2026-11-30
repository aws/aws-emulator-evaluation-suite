"""associate-merged-graphql-api-merge-type-outside-enum-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-merged-graphql-api-merge-type-outside-enum-rejected"
GROUP = "merged-apis"
SERVICES = ["appsync"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _associations(appsync, merged_id: str) -> list[dict]:
    found: list[dict] = []
    token = None
    while True:
        kwargs = {"apiId": merged_id}
        if token:
            kwargs["nextToken"] = token
        page = appsync.list_source_api_associations(**kwargs)
        found.extend(page["sourceApiAssociationSummaries"])
        token = page.get("nextToken")
        if not token:
            return found


def _disassociate(appsync, merged_id: str, source_id: str, association_id: str) -> None:
    """Remove the association and wait until the merged API no longer lists it."""
    try:
        appsync.disassociate_merged_graphql_api(
            sourceApiIdentifier=source_id,
            associationId=association_id,
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    deadline = time.monotonic() + 60
    while any(a["associationId"] == association_id for a in _associations(appsync, merged_id)):
        assert time.monotonic() < deadline, "the association was still listed 60 s after removal"
        time.sleep(3)


def _create_merged(appsync, name: str, role_arn: str) -> dict:
    """CreateGraphqlApi for a MERGED API, retrying while the new role is not yet visible."""
    for attempt in range(8):
        try:
            return appsync.create_graphql_api(
                name=name, authenticationType="AWS_IAM", apiType="MERGED",
                mergedApiExecutionRoleArn=role_arn, tags={"sim2real": CHECK},
            )["graphqlApi"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BadRequestException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AssociateMergedGraphqlApi takes only MANUAL_MERGE or AUTO_MERGE as the merge type: any other
    value is refused and creates no association, while MANUAL_MERGE associates the same pair.
    """
    appsync = ctx.client("appsync")
    unchecked = ctx.client("appsync", config=Config(parameter_validation=False))
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-mergerole-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    source_id = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-mtsrc-"), authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]["apiId"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_graphql_api(apiId=source_id), "NotFoundException")
    )
    merged_id = _create_merged(appsync, ctx.unique_name("sim2real-mtmrg-"), role_arn)["apiId"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_graphql_api(apiId=merged_id), "NotFoundException")
    )

    code, message = _refusal(
        lambda: unchecked.associate_merged_graphql_api(
            sourceApiIdentifier=source_id, mergedApiIdentifier=merged_id,
            sourceApiAssociationConfig={"mergeType": "SCHEDULED_MERGE"},
        )
    )
    assert (code, message) == ("BadRequestException", "Invalid MergeType value"), (
        f"mergeType 'SCHEDULED_MERGE' answered {code!r}: {message!r}"
    )
    leftover = _associations(appsync, merged_id)
    assert leftover == [], f"the refused call left {len(leftover)} association(s)"

    made = appsync.associate_merged_graphql_api(
        sourceApiIdentifier=source_id, mergedApiIdentifier=merged_id,
        sourceApiAssociationConfig={"mergeType": "MANUAL_MERGE"},
    )["sourceApiAssociation"]
    association_id = made["associationId"]
    ctx.on_cleanup(lambda aid=association_id: _disassociate(appsync, merged_id, source_id, aid))

    read = appsync.get_source_api_association(
        mergedApiIdentifier=merged_id, associationId=association_id
    )["sourceApiAssociation"]
    assert read["sourceApiAssociationConfig"] == {"mergeType": "MANUAL_MERGE"}, (
        f"association config read back as {read['sourceApiAssociationConfig']!r}"
    )
    assert read["sourceApiId"] == source_id, "the association names a different source API"
    listed = [a["associationId"] for a in _associations(appsync, merged_id)]
    assert listed == [association_id], f"merged API lists {len(listed)} association(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
