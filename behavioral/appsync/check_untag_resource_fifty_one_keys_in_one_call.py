"""untag-resource-fifty-one-keys-in-one-call."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resource-fifty-one-keys-in-one-call"
GROUP = "tagging"
SERVICES = ["appsync"]

_TAG_LIMIT = 50


def _drop_graphql_api(appsync, api_id: str) -> None:
    try:
        appsync.delete_graphql_api(apiId=api_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """One UntagResource call naming 51 keys, two of them never applied, succeeds: it removes
    exactly the named tags the API held, ignores the absent keys and keeps the unnamed tag.
    """
    appsync = ctx.client("appsync")

    labels = {f"label{i:02d}": f"value{i:02d}" for i in range(1, _TAG_LIMIT)}
    applied = {"sim2real": CHECK, **labels}
    assert len(applied) == _TAG_LIMIT, f"built {len(applied)} tags"

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-untag-"), authenticationType="AWS_IAM", tags=applied
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(lambda: _drop_graphql_api(appsync, api_id))
    arn = api["arn"]

    held = appsync.list_tags_for_resource(resourceArn=arn)["tags"]
    assert held == applied, f"the API holds {len(held)} tags after create, expected {len(applied)}"

    named = sorted(labels) + ["absent50", "absent51"]
    assert len(named) == _TAG_LIMIT + 1, f"built {len(named)} keys to remove"
    answer = appsync.untag_resource(resourceArn=arn, tagKeys=named)
    status = answer["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 204, f"UntagResource with 51 keys answered HTTP {status}, expected 204"

    listed = appsync.list_tags_for_resource(resourceArn=arn)["tags"]
    assert listed == {"sim2real": CHECK}, (
        f"after removing 51 keys ListTagsForResource holds {sorted(listed)!r}, "
        "expected only the unnamed sim2real tag"
    )
    described = appsync.get_graphql_api(apiId=api_id)["graphqlApi"].get("tags")
    assert described == {"sim2real": CHECK}, (
        f"after removing 51 keys GetGraphqlApi reports tags {described!r}, "
        "expected only the unnamed sim2real tag"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
