"""untag-resource-misshapen-arn-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resource-misshapen-arn-rejected"
GROUP = "tagging"
SERVICES = ["appsync"]


def _error(fn):
    """(code, message) of the refusal ``fn`` draws; an unexpected success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tags_until(appsync, arn, want, *, budget_s=30.0):
    """Poll ListTagsForResource until it equals ``want``; raise quoting the last read."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = appsync.list_tags_for_resource(resourceArn=arn)["tags"]
        if seen == want or time.monotonic() > deadline:
            assert seen == want, f"tags read {seen!r}, expected {want!r}"
            return seen
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UntagResource refuses an ARN whose resource segment is not apis/<id> and removes nothing;
    the same key list against the API's own ARN then removes exactly the named key.
    """
    appsync = ctx.client("appsync")
    initial = {"sim2real": CHECK, "keeper": "stays", "removable": "goes"}
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-untag-"), authenticationType="AWS_IAM", tags=initial
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    arn = api["arn"]
    assert arn == f"arn:aws:appsync:{ctx.region}:{ctx.account}:apis/{api_id}", (
        f"the API ARN does not have the apis/<id> form (id length {len(api_id)})"
    )

    # Same length as the real ARN, so only the resource-type segment breaks the pattern.
    misshapen = arn.replace(":apis/", ":apiz/")
    assert len(misshapen) == len(arn), "the misshapen ARN must keep the real ARN's length"
    code, message = _error(
        lambda: appsync.untag_resource(resourceArn=misshapen, tagKeys=["removable"])
    )
    assert (code, message) == ("BadRequestException", "Invalid input resource arn"), (
        f"a misshapen ARN drew {(code, message)!r}"
    )
    _tags_until(appsync, arn, initial)

    appsync.untag_resource(resourceArn=arn, tagKeys=["removable"])
    remaining = {"sim2real": CHECK, "keeper": "stays"}
    _tags_until(appsync, arn, remaining)
    got = appsync.get_graphql_api(apiId=api_id)["graphqlApi"].get("tags")
    assert got == remaining, f"GetGraphqlApi reports tags {got!r}, expected {remaining!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
