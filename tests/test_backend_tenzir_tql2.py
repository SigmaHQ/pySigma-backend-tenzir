# DCSO - pySigma-backend-tenzir
# Copyright (c) 2024-2026 DCSO GmbH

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
        == ['where fieldA.to_lower() == "valuea" and fieldB.to_lower() == "valueb"']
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
        == ['where fieldA.to_lower() == "valuea" or fieldB.to_lower() == "valueb"']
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
            'where (fieldA.to_lower() in ["valuea1", "valuea2"]) and (fieldB.to_lower() in ["valueb1", "valueb2"])'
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
            'where fieldA.to_lower() == "valuea1" and fieldB.to_lower() == "valueb1" or fieldA.to_lower() == "valuea2" and fieldB.to_lower() == "valueb2"'
        ]
    )


def test_tenzir_or_and_not_expression(tenzir_backend: TenzirTQL2Backend):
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
                condition: sel1 and not sel2
        """
            )
        )
        == [
            'where fieldA.to_lower() == "valuea1" and fieldB.to_lower() == "valueb1" and not (fieldA.to_lower() == "valuea2" and fieldB.to_lower() == "valueb2")'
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
        == ['where fieldA.to_lower() in ["valuea", "valueb", "valuec"]']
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
                condition: sel
        """
            )
        )
        == ['where "valuea" in fieldA.to_lower() or "valueb" in fieldA.to_lower()']
    )


def test_tenzir_in_contains_wildcard_expression(tenzir_backend: TenzirTQL2Backend):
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
                        - valueB*
                condition: sel
        """
            )
        )
        == ['where "valuea" in fieldA.to_lower() or "valueb" in fieldA.to_lower()']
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
        == ['where fieldA.match_regex("(?i:foo.*bar)") and fieldB.to_lower() == "foo"']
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
        == ['where fieldA.to_lower() == "c:\\\\test\\\\test.exe"']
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
        == ['where fieldA.to_lower() == "valuea"']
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
        == ['where fieldA.to_lower() == "c:\\\\test\\\\test.exe"']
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
        == ["where fieldA == 12345 and fieldB == 67890"]
    )


def test_tenzir_and_expression_cased(tenzir_backend: TenzirTQL2Backend):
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
                    fieldA|cased: valueA
                    fieldB|cased: valueB
                condition: sel
        """
            )
        )
        == ['where fieldA == "valueA" and fieldB == "valueB"']
    )


def test_tenzir_wildcard_match_expression(tenzir_backend: TenzirTQL2Backend):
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
                            - 'lorem*dolor'
                    condition: sel
            """
            )
        )
        == ['where fieldA.to_lower().match_regex(".*lorem.*dolor.*")']
    )
