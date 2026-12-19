import json

import pytest

from blncs.core.config import ConfigManager
from blncs.core.data_validator import DataValidator
from blncs.core.exceptions import ValidationError


def nested_dict(depth, leaf="end"):
    root = {}
    current = root
    for _ in range(depth):
        child = {}
        current["x"] = child
        current = child
    current["x"] = leaf
    return root


def nested_list(depth):
    root = []
    current = root
    for _ in range(depth):
        child = []
        current.append(child)
        current = child
    current.append("end")
    return root


def dict_leaf(value, depth):
    current = value
    for _ in range(depth):
        current = current["x"]
    return current["x"]


def test_json_depth_limit_matches_config_loader_limit():
    assert DataValidator._MAX_JSON_NESTING_DEPTH == 100
    assert (
        DataValidator._MAX_JSON_NESTING_DEPTH == ConfigManager._MAX_CONFIG_NESTING_DEPTH
    )


@pytest.mark.parametrize("builder", [nested_dict, nested_list])
def test_validate_json_data_rejects_nesting_above_config_depth(builder):
    result = DataValidator().validate_json_data(builder(101))

    assert not result.valid
    assert result.errors == [
        "JSON nesting exceeds the maximum supported depth of 100 levels"
    ]


def test_sanitize_json_rejects_nesting_above_config_depth_with_reason():
    with pytest.raises(ValidationError) as raised:
        DataValidator().sanitize_json(nested_dict(101))

    assert str(raised.value) == (
        "JSON nesting exceeds the maximum supported depth of 100 levels"
    )


def test_deep_serialized_json_returns_validation_error_not_recursion_error():
    deep_json = json.dumps(nested_list(1200))

    result = DataValidator().validate_json_data(deep_json)

    assert not result.valid
    assert result.errors == [
        "JSON nesting exceeds the maximum supported depth of 100 levels"
    ]


def test_json_at_depth_boundary_remains_accepted_and_sanitized():
    validator = DataValidator()
    data = nested_dict(100, leaf="  <b>ok</b>  ")

    direct = validator.sanitize_json(data)
    result = validator.validate_json_data(data)

    assert dict_leaf(direct, 100) == "&lt;b&gt;ok&lt;/b&gt;"
    assert result.valid
    assert result.errors == []
    assert dict_leaf(result.sanitized_value, 100) == "&lt;b&gt;ok&lt;/b&gt;"


def test_extremely_deep_serialized_json_parse_failure_is_validation_error():
    deep_json = "[" * 10000 + "0" + "]" * 10000

    result = DataValidator().validate_json_data(deep_json)

    assert not result.valid
    assert result.errors == [
        "JSON nesting exceeds the maximum supported depth of 100 levels"
    ]
