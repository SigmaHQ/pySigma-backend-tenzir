# DCSO - pySigma-backend-tenzir
# Copyright (c) 2024,2025 DCSO GmbH

import pytest
from sigma.collection import SigmaCollection
from sigma.backends.tenzir import TenzirTQLBackend


@pytest.fixture
def tenzir_backend():
    return TenzirTQLBackend()


class TestTenzirTQL:
    """
    Test Class for Tenzir Backend
    """

    def test_tenzir_and_expression(self, tenzir_backend: TenzirTQLBackend):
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

    def test_tenzir_or_expression(self, tenzir_backend: TenzirTQLBackend):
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

    def test_tenzir_and_or_expression(self, tenzir_backend: TenzirTQLBackend):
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

    def test_tenzir_or_and_expression(self, tenzir_backend: TenzirTQLBackend):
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

    def test_tenzir_in_expression(self, tenzir_backend: TenzirTQLBackend):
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
                            - valueC*
                    condition: sel
            """
                )
            )
            == ['where fieldA in ["valueA", "valueB", "valueC*"]']
        )

    def test_tenzir_regex_query(self, tenzir_backend: TenzirTQLBackend):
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
            == ['where fieldA == /foo.*bar/ and fieldB == "foo"']
        )

    def test_tenzir_cidr_query(self, tenzir_backend: TenzirTQLBackend):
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

    def test_tenzir_value_escaping(
        self, tenzir_backend: TenzirTQLBackend
    ):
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
                            Image: 'c:\windows\system32\Sysmon.exe'
                        condition: sel
                """
                )
            )
            == ['where Image == "c:\windows\system32\Sysmon.exe"']
        )

    # TODO: The following test should end in "not supported"
    # def test_tenzir_field_name_with_whitespace(tenzir_backend: TenzirTQLBackend):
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
    #         == ['where \'field name\' == "value"']
    #     )

    # TODO: implement tests for all backend features that don't belong to the base class defaults, e.g. features that were
    # implemented with custom code, deferred expressions etc.
