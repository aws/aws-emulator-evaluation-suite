"""list-source-api-associations-one-item-pages-walk-every-association-once."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-source-api-associations-one-item-pages-walk-every-association-once"
GROUP = "pagination"
SERVICES = ["appsync"]

_API_ID = re.compile(r"^[a-z0-9]{26}$")
_ASSOC_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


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


def _gone(read, budget_s: float, what: str) -> None:
    """Poll ``read()`` until it raises NotFoundException; raise naming ``what`` otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still readable after {budget_s}s")
        time.sleep(2)


def _disassociate_all(api, merged_id: str, assoc_ids: list) -> None:
    """Remove every association, then wait until none of them is readable."""
    for aid in assoc_ids:
        _teardown(lambda a=aid: api.disassociate_source_graphql_api(
            mergedApiIdentifier=merged_id, associationId=a), "NotFoundException")()
    for aid in assoc_ids:
        _gone(lambda a=aid: api.get_source_api_association(
            mergedApiIdentifier=merged_id, associationId=a), 40.0, "a source API association")


def _create_merged(api, name: str, role_arn: str, budget_s: float) -> dict:
    """Create the merged API, retrying the refusal a not-yet-visible new role draws."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    for _ in range(10):
        try:
            return api.create_graphql_api(
                name=name, authenticationType="API_KEY", apiType="MERGED",
                mergedApiExecutionRoleArn=role_arn, tags={"sim2real": CHECK},
            )["graphqlApi"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BadRequestException" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("the merged API was refused on every attempt while its role propagated")


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With maxResults=1 a merged API's first association page holds one and a nextToken;
    passing it back yields the other, no association twice, and the last page carries no token.
    """
    api = ctx.client("appsync")
    iam = ctx.client("iam")

    source_ids = []
    for label in ("a", "b"):
        src = api.create_graphql_api(
            name=ctx.unique_name(f"sim2real-sapages-src{label}-"),
            authenticationType="API_KEY", tags={"sim2real": CHECK},
        )["graphqlApi"]
        sid = src["apiId"]
        ctx.on_cleanup(_teardown(lambda a=sid: api.delete_graphql_api(apiId=a), "NotFoundException"))
        assert _API_ID.match(sid), f"source apiId {sid!r} is not 26 lowercase alphanumerics"
        source_ids.append(sid)

    role = ctx.unique_name("sim2real-sapages-role-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _drop_role(rn=role) -> None:
        _teardown(lambda: iam.delete_role_policy(RoleName=rn, PolicyName="source-access"),
                  "NoSuchEntity")()
        _teardown(lambda: iam.delete_role(RoleName=rn), "NoSuchEntity")()

    ctx.on_cleanup(_drop_role)
    arns = [f"arn:aws:appsync:{ctx.region}:{ctx.account}:apis/{s}" for s in source_ids]
    iam.put_role_policy(RoleName=role, PolicyName="source-access", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["appsync:SourceGraphQL"],
            "Resource": arns + [f"{a}/*" for a in arns]}]}))

    merged = _create_merged(api, ctx.unique_name("sim2real-sapages-merged-"), role_arn,
                            max(20.0, min(90.0, ctx.time_left() / 4)))
    merged_id = merged["apiId"]

    def _drop_merged(m=merged_id) -> None:
        _teardown(lambda: api.delete_graphql_api(apiId=m), "NotFoundException")()
        _gone(lambda: api.get_graphql_api(apiId=m), 60.0, "the merged API")

    ctx.on_cleanup(_drop_merged)
    assert _API_ID.match(merged_id), f"merged apiId {merged_id!r} is not 26 lowercase alphanumerics"

    assoc_ids: list = []
    ctx.on_cleanup(lambda m=merged_id, ids=assoc_ids: _disassociate_all(api, m, ids))
    expected = {}
    for sid in source_ids:
        assoc = api.associate_source_graphql_api(
            mergedApiIdentifier=merged_id, sourceApiIdentifier=sid,
            sourceApiAssociationConfig={"mergeType": "MANUAL_MERGE"},
        )["sourceApiAssociation"]
        aid = assoc["associationId"]
        assoc_ids.append(aid)
        assert _ASSOC_ID.match(aid), f"associationId {aid!r} is not a lowercase UUID"
        expected[aid] = sid

    deadline = time.monotonic() + max(15.0, min(60.0, ctx.time_left() / 4))
    while True:
        unpaged = api.list_source_api_associations(apiId=merged_id, maxResults=25)
        seen = {s["associationId"] for s in unpaged["sourceApiAssociationSummaries"]}
        if set(expected) <= seen:
            break
        assert time.monotonic() < deadline, f"listing showed {len(seen)} of 2 associations"
        time.sleep(1)

    first = api.list_source_api_associations(apiId=merged_id, maxResults=1)
    page1 = first["sourceApiAssociationSummaries"]
    assert len(page1) == 1, f"maxResults=1 returned {len(page1)} associations"
    token = first.get("nextToken")
    assert isinstance(token, str) and re.match(r"^\S+$", token), (
        f"a full first page of two associations carried nextToken {token!r}"
    )

    second = api.list_source_api_associations(apiId=merged_id, maxResults=1, nextToken=token)
    page2 = second["sourceApiAssociationSummaries"]
    assert len(page2) == 1, f"the continuation page held {len(page2)} associations"
    assert "nextToken" not in second, "the last page of two associations still carried a nextToken"

    walked = [s["associationId"] for s in page1 + page2]
    assert len(set(walked)) == 2 and set(walked) == set(expected), (
        f"the pages listed {len(set(walked))} distinct of {len(walked)} entries, "
        f"{len(set(walked) & set(expected))} of them the check's own two associations"
    )
    for s in page1 + page2:
        assert s["mergedApiId"] == merged_id, "a summary names a different merged API"
        assert s["sourceApiId"] == expected[s["associationId"]], (
            "a summary pairs its association with a source API it was not made from"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
