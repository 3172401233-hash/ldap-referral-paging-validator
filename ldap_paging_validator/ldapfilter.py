"""Minimal RFC 4515 filter parser and evaluator for deterministic fixtures."""

from __future__ import annotations

import re
from typing import Any
from functools import lru_cache

from .models import Entry

FilterNode = tuple[Any, ...]


@lru_cache(maxsize=256)
def wildcard_regex(pattern: str) -> re.Pattern[str]:
    pieces = ["^"]
    for char in pattern:
        if char == "*":
            pieces.append(".*")
        else:
            pieces.append(re.escape(char))
    pieces.append("$")
    return re.compile("".join(pieces), re.IGNORECASE)


def wildcard_match(value: str, pattern: str) -> bool:
    if "*" not in pattern:
        return value.lower() == pattern.lower()
    return wildcard_regex(pattern).fullmatch(value) is not None


class FilterParser:
    def __init__(self, text: str) -> None:
        self.text = (text or "").strip()
        self.index = 0

    def parse(self) -> FilterNode:
        if not self.text:
            return ("leaf", "objectclass", "=", "*")
        node = self.parse_node()
        self.skip_whitespace()
        if self.index != len(self.text):
            raise ValueError(f"trailing filter text at {self.index}: {self.text[self.index:]}")
        return node

    def skip_whitespace(self) -> None:
        while self.index < len(self.text) and self.text[self.index].isspace():
            self.index += 1

    def parse_node(self) -> FilterNode:
        self.skip_whitespace()
        self.expect("(")
        self.skip_whitespace()
        if self.peek() in "&|!":
            operator = self.text[self.index]
            self.index += 1
            children: list[FilterNode] = []
            while True:
                self.skip_whitespace()
                if self.peek() == ")":
                    break
                children.append(self.parse_node())
            self.expect(")")
            return (operator, tuple(children))
        return self.parse_leaf()

    def parse_leaf(self) -> FilterNode:
        start = self.index
        escaped = False
        while self.index < len(self.text):
            char = self.text[self.index]
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == ")":
                break
            self.index += 1
        content = self.text[start:self.index].strip()
        self.expect(")")
        match = re.search(r"(<=|>=|~=|:=|=)", content)
        if not match:
            raise ValueError(f"invalid LDAP filter leaf: {content!r}")
        attribute = content[: match.start()].strip().lower()
        operator = match.group(1)
        value = content[match.end() :].strip()
        return ("leaf", attribute, operator, value)

    def peek(self) -> str:
        return self.text[self.index] if self.index < len(self.text) else ""

    def expect(self, char: str) -> None:
        self.skip_whitespace()
        if self.peek() != char:
            raise ValueError(f"expected {char!r} at {self.index} in {self.text!r}")
        self.index += 1


def parse_filter(text: str) -> FilterNode:
    return FilterParser(text).parse()


def entry_matches(entry: Entry, node: FilterNode) -> bool:
    kind = node[0]
    if kind == "&":
        return all(entry_matches(entry, child) for child in node[1])
    if kind == "|":
        return any(entry_matches(entry, child) for child in node[1])
    if kind == "!":
        return not entry_matches(entry, node[1][0])

    _, attribute, operator, value = node
    if attribute == "dn":
        values = [entry.dn]
    else:
        values = entry.attributes.get(attribute, [])
    if operator == "=":
        if value == "*":
            return bool(values)
        return any(wildcard_match(item, value) for item in values)
    if operator == "~=":
        return any(value.lower() in item.lower() for item in values)
    if operator in (">=", "<="):
        numeric_values: list[float] = []
        for item in values:
            try:
                numeric_values.append(float(item))
            except ValueError:
                continue
        try:
            target = float(value)
        except ValueError:
            return False
        return any(
            item >= target if operator == ">=" else item <= target
            for item in numeric_values
        )
    return False
