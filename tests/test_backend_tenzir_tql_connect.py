# DCSO - pySigma-backend-tenzir
# Copyright (c) 2024 DCSO GmbH

import pytest
from pathlib import Path
import subprocess
import json

from sigma.collection import SigmaCollection
from sigma.backends.tenzir import TenzirTQLBackend

TENZIR_EXECUTABLE = "/opt/tenzir/bin/tenzir"


def tenzir_available_test():
    my_file = Path(TENZIR_EXECUTABLE)
    if my_file.is_file():
        return True
    else:
        return False


@pytest.fixture(scope="class", name="prepare_tenzir_data")
@pytest.mark.skipif(
    tenzir_available_test is False, reason="Tenzir not available... Skipping tests..."
)
def fixture_prepare_test_data(tmp_path_factory):
    if tenzir_available_test():
        test_data = [
            {"fieldA": "valueA", "fieldB": "valueB"},
            {"fieldA": "otherisempty", "fieldB": ""},
            {"fieldK": "dot.value"},
            {"fieldA": "valueA1", "fieldB": "valueB1"},
            {"fieldA": "valueA2", "fieldB": "valueB2"},
            {"fieldA": "foosamplebar", "fieldB": "foo"},
            {"ipfield": "192.168.1.1"},
            {"ipfield": "fe80:0000:0000:0000:0000:0000:0000:beef"},
            {"ipfield": "2603:1080:beef::1"},
            {"ipfield": "10.5.5.5"},
            {"field name": "value"},
            {"textFieldA": "value with spaces"},
            {"textFieldA": "value2 with spaces"},
            {"keywordFieldA": "value with spaces"},
            {"keywordFieldA": "value2 with spaces"},
            {
                "OriginalFileName": "Cmd.exe",
                "CommandLine": "something < someother",
            },
            {
                "OriginalFileName": "Cmd.exe",
                "CommandLine": "something > someother",
            },
            {
                "OriginalFileName": "Cmd.exe",
                "CommandLine": "without angle bracket",
            },
            {
                "Image": "c:\\windows\\system32\\Sysmon.exe",
                "Description": "System activity monitor",
                "CommandLine": "Sysmon.exe -u",
            },
            {
                "Image": "c:\\windows\\system32\\Sysmon.exe",
                "Description": "System activity monitor",
                "CommandLine": "Sysmon.exe /u",
            },
            {
                "Image": "c:\\windows\\system32\\nonsysmon.exe",
                "Description": "System idle monitor",
                "CommandLine": "nonsysmon.exe -u",
            },
            {
                "Image": "c:\\windows\\system32\\nonsysmon.exe",
                "Description": "System idle monitor",
                "CommandLine": "nonsysmon.exe /u",
            },
            {
                "Image": "c:\\windows\\system32\\bitsadmin.exe",
                "CommandLine": "bitsadmin.exe /transfer https://sigmahq.io/",
            },
            {
                "Image": "c:\\windows\\system32\\bitsadmin.exe",
                "CommandLine": "bitsadmin.exe /create https://sigmahq.io/ /addfile testdata2",
            },
            {
                "Image": "c:\\windows\\system32\\bitsadmin.exe",
                "CommandLine": "bitsadmin.exe /create smbfs://testdatashouldnotmatch",
            },
            {"quotationMessage": "Failed to generate curve25519 keys"},
        ]
        tmp_file_path = tmp_path_factory.mktemp("data") / "test.json"
        tmp_file_path.write_text(
            "\n".join([json.dumps(record) for record in test_data])
        )
        return tmp_file_path


@pytest.fixture
def tenzir_backend():
    return TenzirTQLBackend()


@pytest.mark.skipif(tenzir_available_test() is False, reason="Tenzir not available")
class TestTenzirTQLConnect:
    """
    Test Class for Tenzir Backend
    """

    def query_backend_hits(self, testdata: list, query: str, num_wanted=0):
        "Executes tenzir as subprocess to execute the query."

        result_cnt = subprocess.run(
            [
                TENZIR_EXECUTABLE,
                f"load file {testdata} | read json | {query} | summarize count=count(.) | write json -c",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        result = subprocess.run(
            [
                TENZIR_EXECUTABLE,
                f"load file {testdata} | read json | {query} | write json -c",
            ],
            stdout=subprocess.PIPE,
            check=False,
        )
        assert result_cnt.returncode == 0
        rjson = json.loads(result_cnt.stdout)
        assert "count" in rjson
        assert rjson["count"] == num_wanted
        grmpf = result.stdout.decode("utf-8")
        grmpf = grmpf.replace("}\n{", "},{")
        grmpf = grmpf.replace("\n", "")
        result_json = json.loads("[" + grmpf + "]")
        return result_json

    def test_tenzir_connect_and_expression(
        self, prepare_tenzir_data, tenzir_backend: TenzirTQLBackend
    ):
        rule = SigmaCollection.from_yaml(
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
        query = tenzir_backend.convert(rule)[0]
        self.query_backend_hits(query=query, num_wanted=1, testdata=prepare_tenzir_data)

    def test_tenzir_or_expression(
        self, prepare_tenzir_data, tenzir_backend: TenzirTQLBackend
    ):
        rule = SigmaCollection.from_yaml(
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

        query = tenzir_backend.convert(rule)[0]
        self.query_backend_hits(query=query, num_wanted=1, testdata=prepare_tenzir_data)

    def test_tenzir_and_or_expression(
        self, prepare_tenzir_data, tenzir_backend: TenzirTQLBackend
    ):
        rule = SigmaCollection.from_yaml(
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

        query = tenzir_backend.convert(rule)[0]
        self.query_backend_hits(query=query, num_wanted=2, testdata=prepare_tenzir_data)

    def test_tenzir_or_and_expression(
        self, prepare_tenzir_data, tenzir_backend: TenzirTQLBackend
    ):
        rule = SigmaCollection.from_yaml(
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
        query = tenzir_backend.convert(rule)[0]
        self.query_backend_hits(query=query, num_wanted=2, testdata=prepare_tenzir_data)

    def test_tenzir_in_expression(
        self, prepare_tenzir_data, tenzir_backend: TenzirTQLBackend
    ):
        rule = SigmaCollection.from_yaml(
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

        query = tenzir_backend.convert(rule)[0]
        self.query_backend_hits(query=query, num_wanted=1, testdata=prepare_tenzir_data)

    def test_tenzir_regex_query(
        self, prepare_tenzir_data, tenzir_backend: TenzirTQLBackend
    ):
        rule = SigmaCollection.from_yaml(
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

        query = tenzir_backend.convert(rule)[0]
        self.query_backend_hits(query=query, num_wanted=1, testdata=prepare_tenzir_data)

    def test_tenzir_cidr_v4_query(
        self, prepare_tenzir_data, tenzir_backend: TenzirTQLBackend
    ):
        rule = SigmaCollection.from_yaml(
            """
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        ipfield|cidr: 192.168.0.0/16
                    condition: sel
            """
        )

        query = tenzir_backend.convert(rule)[0]
        self.query_backend_hits(query=query, num_wanted=1, testdata=prepare_tenzir_data)

    def test_tenzir_cidr_v6_query(
        self, prepare_tenzir_data, tenzir_backend: TenzirTQLBackend
    ):
        rule = SigmaCollection.from_yaml(
            """
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        ipfield|cidr:
                            - 'fe80::/10'
                            - '2603:1080::/25'
                    condition: sel
            """
        )

        query = tenzir_backend.convert(rule)[0]
        self.query_backend_hits(query=query, num_wanted=2, testdata=prepare_tenzir_data)

    # Deactivated Test: 
    # ToDo: Do not quote if is_ip(value)
    # If value is an IP address the backend should NOT quote them
    # like it does with normal strings.
    # def test_tenzir_cidr_ip_query(
    #     self, prepare_tenzir_data, tenzir_backend: TenzirTQLBackend
    # ):
    #     rule = SigmaCollection.from_yaml(
    #         """
    #             title: Test
    #             status: test
    #             logsource:
    #                 category: test_category
    #                 product: test_product
    #             detection:
    #                 sel:
    #                     ipfield: 192.168.1.1
    #                 condition: sel
    #         """
    #     )

    #     query = tenzir_backend.convert(rule)[0]
    #     self.query_backend_hits(query=query, num_wanted=1, testdata=prepare_tenzir_data)

    # Deactivated Test: Field Names with whitespaces are NOT allowed in Tenzir TQL
    # def test_tenzir_field_name_with_whitespace(
    #     self, prepare_tenzir_data, tenzir_backend: TenzirTQLBackend
    # ):
    #     rule = SigmaCollection.from_yaml(
    #         """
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
    #     )

    #     query = tenzir_backend.convert(rule)[0]
    #     self.query_backend_hits(query=query, num_wanted=1, testdata=prepare_tenzir_data)

    def test_tenzir_value_escaping(
        self, prepare_tenzir_data, tenzir_backend: TenzirTQLBackend
    ):
        rule = SigmaCollection.from_yaml(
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

        query = tenzir_backend.convert(rule)[0]
        self.query_backend_hits(query=query, num_wanted=2, testdata=prepare_tenzir_data)
