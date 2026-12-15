"""Integration fixtures (examples/) and the StubAnalyzer test double for P2/P4."""
import json

import pytest

from cti_ai.security import InvalidInputError
from cti_ai.testing import StubAnalyzer, list_examples, load_example


@pytest.fixture(scope="module")
def examples():
    names = list_examples()
    if not names:
        pytest.skip("examples not generated (scripts/make_examples.py)")
    return names


def test_examples_validate_against_published_schema(examples, settings):
    import jsonschema

    schema = json.loads((settings.data_dir.parent / "cti_ai/schemas/analysis_result.schema.json").read_text("utf-8"))
    for name in examples:
        jsonschema.validate(load_example(name), schema)


def test_stub_marks_itself_and_keeps_input_validation(examples):
    stub = StubAnalyzer(examples[0])
    r = stub.analyze("any text", report_id="p4-test-1")
    assert r["report_id"] == "p4-test-1" and r["analysis_metadata"]["stub"] is True
    assert any("STUB RESULT" in w for w in r["analysis_metadata"]["warnings"])
    with pytest.raises(InvalidInputError):
        stub.analyze("")
    with pytest.raises(InvalidInputError):
        stub.analyze("x", report_id="../bad")
