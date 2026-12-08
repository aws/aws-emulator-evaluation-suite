"""batch-execute-statement-26-selects-rejected-25-answer-in-order."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'batch-execute-statement-26-selects-rejected-25-answer-in-order'
GROUP = 'partiql-batch'
SERVICES = ['dynamodb']

_CAP = 25


def _drop(ddb, name: str) -> None:
    """Delete the table once it can be deleted; an absent table is already gone."""
    try:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "CREATING":
            ddb.get_waiter("table_exists").wait(
                TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
            )
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refused(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success raises, quoting the answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted: {str(answer)[:400]!r}")


def _selects(table: str, labels: list[str]) -> list[dict]:
    return [
        {"Statement": f'SELECT pk, ordinal FROM "{table}" WHERE pk = ?',
         "Parameters": [{"S": label}]}
        for label in labels
    ]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A PartiQL batch of 26 singleton SELECTs is refused whole, while 25 of them each return
    their own item, in the order the statements were sent rather than in key order."""
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-pqbatch-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    labels = [f"key-{n:02d}" for n in range(_CAP + 1)]
    for chunk in (labels[:_CAP], labels[_CAP:]):
        answer = ddb.batch_write_item(RequestItems={table: [
            {"PutRequest": {"Item": {"pk": {"S": label}, "ordinal": {"N": str(labels.index(label))}}}}
            for label in chunk
        ]})
        assert not answer.get("UnprocessedItems"), (
            f"seeding left unprocessed items: {answer.get('UnprocessedItems')!r}"
        )

    code, message = _refused(
        lambda: ddb.batch_execute_statement(Statements=_selects(table, labels))
    )
    assert code == "ValidationException", f"a 26-SELECT batch was refused with {code!r}: {message!r}"
    # The request list echoed between the quotes is rendered by the service, so it is cut out
    # by its fixed delimiters and the rest of the message is compared whole.
    lead = "1 validation error detected: Value '"
    tail = ("' at 'statements' failed to satisfy constraint: "
            "Member must have length less than or equal to 25")
    echoed = message[len(lead):message.rfind(tail)] if message.rfind(tail) > 0 else message
    assert message == f"{lead}{echoed}{tail}", (
        f"a 26-SELECT batch was refused with message {message[:160]!r}...{message[-120:]!r}"
    )

    # Reverse key order, so an answer sorted by key cannot pass for one in statement order.
    asked = list(reversed(labels[:_CAP]))
    answer = ddb.batch_execute_statement(Statements=_selects(table, asked))
    responses = answer["Responses"]
    assert len(responses) == _CAP, f"25 SELECTs produced {len(responses)} responses"
    errors = [r["Error"] for r in responses if "Error" in r]
    assert errors == [], f"SELECTs in the 25-statement batch failed: {errors!r}"
    got = [r["Item"]["pk"]["S"] for r in responses]
    assert got == asked, f"the batch answered keys in order {got!r}, expected {asked!r}"
    ordinals = [int(r["Item"]["ordinal"]["N"]) for r in responses]
    assert ordinals == [labels.index(label) for label in asked], (
        f"the items read carried ordinals {ordinals!r}, not those written for {asked!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
