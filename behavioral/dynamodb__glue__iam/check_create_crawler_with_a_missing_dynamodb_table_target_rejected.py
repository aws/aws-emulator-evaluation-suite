"""create-crawler-with-a-missing-dynamodb-table-target-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-crawler-with-a-missing-dynamodb-table-target-rejected"
GROUP = "crawler-classification"
SERVICES = ["dynamodb", "glue", "iam"]

def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _failure(fn) -> tuple[str, str]:
    """(code, message) ``fn`` is refused with; an accepted call fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _create(glue, **kwargs) -> tuple[str, str] | None:
    """CreateCrawler, waiting out the short window in which a new role is not yet assumable."""
    attempt = 0
    while True:
        try:
            glue.create_crawler(**kwargs)
            return None
        except ClientError as exc:
            err = exc.response["Error"]
            if "unable to assume" not in err["Message"] or attempt == 9:
                return err["Code"], err["Message"]
        time.sleep(min(2 ** attempt, 10))
        attempt += 1


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateCrawler refuses a DynamoDB target naming a table that does not exist, naming the
    missing target and creating no crawler; the same call naming a real table succeeds.
    """
    dynamodb = ctx.client("dynamodb")
    glue = ctx.client("glue")
    iam = ctx.client("iam")

    real = ctx.unique_name("sim2real-xsvc-ddbreal-")
    real_arn = dynamodb.create_table(
        TableName=real,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: dynamodb.delete_table(TableName=real), "ResourceNotFoundException"))
    dynamodb.get_waiter("table_exists").wait(TableName=real, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    absent = ctx.unique_name("sim2real-xsvc-ddbabsent-")
    absent_arn = real_arn.rsplit("/", 1)[0] + "/" + absent

    database = ctx.unique_name("sim2real-xsvc-ddbmissdb-")
    glue.create_database(DatabaseInput={"Name": database}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))

    role = ctx.unique_name("sim2real-xsvc-ddbmissrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    # Both table ARNs are granted, so the refusal can only come from the table being absent.
    iam.put_role_policy(RoleName=role, PolicyName="describe-tables", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["dynamodb:DescribeTable", "dynamodb:Scan"],
            "Resource": [real_arn, absent_arn],
        }],
    }))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="describe-tables"), "NoSuchEntity"))

    refused = ctx.unique_name("sim2real-xsvc-ddbmisscr-")
    ctx.on_cleanup(_teardown(lambda: glue.delete_crawler(Name=refused), "EntityNotFoundException"))
    outcome = _create(
        glue, Name=refused, Role=role_arn, DatabaseName=database,
        Targets={"DynamoDBTargets": [{"Path": absent}]}, Tags={"sim2real": CHECK},
    )
    assert outcome is not None, "CreateCrawler accepted a DynamoDB target naming a table that does not exist"
    code, message = outcome
    assert code == "InvalidInputException", f"refusal code was {code!r}"
    assert message.startswith("DynamoDB target ") and message.endswith(" does not exist."), (
        f"refusal message was {message!r}"
    )
    assert absent in message, "the refusal message does not name the missing table"
    code, message = _failure(lambda: glue.get_crawler(Name=refused))
    assert code == "EntityNotFoundException", f"reading the refused crawler gave code {code!r}"
    assert message.startswith("Crawler entry with name ") and message.endswith(" does not exist"), (
        f"reading the refused crawler gave message {message!r}"
    )
    assert refused in message, "the lookup message does not name the refused crawler"

    accepted = ctx.unique_name("sim2real-xsvc-ddbokcr-")
    ctx.on_cleanup(_teardown(lambda: glue.delete_crawler(Name=accepted), "EntityNotFoundException"))
    outcome = _create(
        glue, Name=accepted, Role=role_arn, DatabaseName=database,
        Targets={"DynamoDBTargets": [{"Path": real}]}, Tags={"sim2real": CHECK},
    )
    assert outcome is None, f"CreateCrawler naming the real table was refused: {outcome!r}"
    stored = glue.get_crawler(Name=accepted)["Crawler"]
    paths = [t["Path"] for t in stored["Targets"]["DynamoDBTargets"]]
    assert paths == [real], f"the accepted crawler's DynamoDB targets were {paths!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
