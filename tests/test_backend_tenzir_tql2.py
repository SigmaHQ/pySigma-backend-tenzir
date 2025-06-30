# DCSO - pySigma-backend-tenzir
# Copyright (c) 2024,2025 DCSO GmbH

import pytest
from sigma.collection import SigmaCollection
from sigma.backends.tenzir import TenzirTQL2Backend


@pytest.fixture
def tenzir_backend():
    return TenzirTQL2Backend()


# TODO: implement tests for some basic queries and their expected results.
def test_tenzir_and_expression(tenzir_backend: TenzirTQL2Backend):
    assert (
        tenzir_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: valueA
                    fieldB: valueB
                condition: sel
        """
            )
        )
        == ['where fieldA == "valueA" and fieldB == "valueB"']
    )


def test_tenzir_or_expression(tenzir_backend: TenzirTQL2Backend):
    assert (
        tenzir_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    fieldA: valueA
                sel2:
                    fieldB: valueB
                condition: 1 of sel*
        """
            )
        )
        == ['where fieldA == "valueA" or fieldB == "valueB"']
    )


def test_tenzir_and_or_expression(tenzir_backend: TenzirTQL2Backend):
    assert (
        tenzir_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA:
                        - valueA1
                        - valueA2
                    fieldB:
                        - valueB1
                        - valueB2
                condition: sel
        """
            )
        )
        == [
            'where (fieldA in ["valueA1", "valueA2"]) and (fieldB in ["valueB1", "valueB2"])'
        ]
    )


def test_tenzir_or_and_expression(tenzir_backend: TenzirTQL2Backend):
    assert (
        tenzir_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    fieldA: valueA1
                    fieldB: valueB1
                sel2:
                    fieldA: valueA2
                    fieldB: valueB2
                condition: 1 of sel*
        """
            )
        )
        == [
            'where fieldA == "valueA1" and fieldB == "valueB1" or fieldA == "valueA2" and fieldB == "valueB2"'
        ]
    )


def test_tenzir_in_expression(tenzir_backend: TenzirTQL2Backend):
    assert (
        tenzir_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA:
                        - valueA
                        - valueB
                        - valueC
                condition: sel
        """
            )
        )
        == ['where fieldA in ["valueA", "valueB", "valueC"]']
    )


def test_tenzir_in_contains_expression(tenzir_backend: TenzirTQL2Backend):
    assert (
        tenzir_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|contains:
                        - valueA
                        - valueB
                        - valueC
                condition: sel
        """
            )
        )
        == ['where "valueA" in fieldA or "valueB" in fieldA or "valueC" in fieldA']
    )


def test_tenzir_regex_query(tenzir_backend: TenzirTQL2Backend):
    assert (
        tenzir_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|re: foo.*bar
                    fieldB: foo
                condition: sel
        """
            )
        )
        == ['where fieldA.match_regex("foo.*bar") and fieldB == "foo"']
    )


def test_tenzir_cidr_query(tenzir_backend: TenzirTQL2Backend):
    assert (
        tenzir_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    field|cidr: 192.168.0.0/16
                condition: sel
        """
            )
        )
        == ["where field in 192.168.0.0/16"]
    )


# def test_tenzir_field_name_with_whitespace(tenzir_backend: TenzirTQL2Backend):
#     assert (
#         tenzir_backend.convert(
#             SigmaCollection.from_yaml(
#                 """
#             title: Test
#             status: test
#             logsource:
#                 category: test_category
#                 product: test_product
#             detection:
#                 sel:
#                     field name: value
#                 condition: sel
#         """
#             )
#         )
#         == ['where this[\"field name\"] == "value"']
#     )


def test_tenzir_value_escaping(tenzir_backend: TenzirTQL2Backend):
    assert (
        tenzir_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: 'c:\\test\\test.exe'
                condition: sel
        """
            )
        )
        == ['where fieldA == "c:\\\\test\\\\test.exe"']
    )


def test_tenzir_tolower(tenzir_backend: TenzirTQL2Backend):
    assert (
        tenzir_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA.to_lower(): 'ValueA'
                condition: sel
        """
            )
        )
        == ['where fieldA.to_lower() == "ValueA".to_lower()']
    )


def test_tenzir_tolower_escaping(tenzir_backend: TenzirTQL2Backend):
    assert (
        tenzir_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA.to_lower(): 'c:\\test\\test.exe'
                condition: sel
        """
            )
        )
        == ['where fieldA.to_lower() == "c:\\\\test\\\\test.exe".to_lower()']
    )

def test_tenzir_onlynum_toint(tenzir_backend: TenzirTQL2Backend):
    assert (
        tenzir_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: 12345
                    fieldB: '67890'
                condition: sel
        """
            )
        )
        == ['where fieldA == 12345 and fieldB == 67890']
    )
