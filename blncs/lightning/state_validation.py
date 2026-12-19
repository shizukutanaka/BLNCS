"""Shared validation helpers for persisted Lightning state entries."""

import types
from dataclasses import fields, is_dataclass
from enum import Enum
from typing import Any, Union, get_args, get_origin


def validate_dataclass_shape(instance: Any, label: str) -> None:
    """Validate that a dataclass instance's fields match their declared shapes."""
    if not is_dataclass(instance) or isinstance(instance, type):
        raise TypeError(f"{label} must be a dataclass instance")

    for field in fields(instance):
        value = getattr(instance, field.name)
        _validate_value_shape(value, field.type, f"{label}.{field.name}")


def _validate_value_shape(value: Any, expected_type: Any, path: str) -> None:
    if expected_type is Any:
        return

    origin = get_origin(expected_type)
    args = get_args(expected_type)

    union_type = getattr(types, "UnionType", None)
    if origin is Union or (union_type is not None and origin is union_type):
        for option in args:
            if option is type(None):
                if value is None:
                    return
                continue
            try:
                _validate_value_shape(value, option, path)
                return
            except TypeError:
                pass
        expected_names = ", ".join(_type_name(option) for option in args)
        raise TypeError(
            f"{path} must be one of ({expected_names}), got {type(value).__name__}"
        )

    if origin is list:
        if not isinstance(value, list):
            raise TypeError(f"{path} must be a list, got {type(value).__name__}")
        item_type = args[0] if args else Any
        for index, item in enumerate(value):
            _validate_value_shape(item, item_type, f"{path}[{index}]")
        return

    if expected_type is float:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise TypeError(f"{path} must be a number, got {type(value).__name__}")
        return

    if expected_type is int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise TypeError(f"{path} must be an integer, got {type(value).__name__}")
        return

    if expected_type is bool:
        if not isinstance(value, bool):
            raise TypeError(f"{path} must be a boolean, got {type(value).__name__}")
        return

    if expected_type is str:
        if not isinstance(value, str):
            raise TypeError(f"{path} must be a string, got {type(value).__name__}")
        return

    if isinstance(expected_type, type) and issubclass(expected_type, Enum):
        if not isinstance(value, expected_type):
            raise TypeError(
                f"{path} must be {_type_name(expected_type)}, got {type(value).__name__}"
            )
        return

    if isinstance(expected_type, type) and is_dataclass(expected_type):
        if not isinstance(value, expected_type):
            raise TypeError(
                f"{path} must be {_type_name(expected_type)}, got {type(value).__name__}"
            )
        validate_dataclass_shape(value, path)
        return

    if isinstance(expected_type, type) and not isinstance(value, expected_type):
        raise TypeError(
            f"{path} must be {_type_name(expected_type)}, got {type(value).__name__}"
        )


def _type_name(type_value: Any) -> str:
    return getattr(type_value, "__name__", str(type_value))
