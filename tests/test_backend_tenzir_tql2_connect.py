# DCSO - pySigma-backend-tenzir
# Copyright (c) 2024-2026 DCSO GmbH

import pytest
import re
import ipaddress
from pathlib import Path
import subprocess
import json

from sigma.collection import SigmaCollection
from sigma.backends.tenzir import TenzirTQL2Backend

TENZIR_EXECUTABLE = "/opt/tenzir/bin/tenzir"


def tenzir_available_test():
    my_file = Path(TENZIR_EXECUTABLE)
    if my_file.is_file():
        return True
    else:
        return False


@pytest.fixture(scope="class", name="prepare_tenzir_data")
def fixture_prepare_test_data():
    if tenzir_available_test():
        test_data = [
            {"fieldA": "valueA", "fieldB": "valueB"},
            {"fieldA": "valueC*"},
            {"fieldA": "Lorem ipsum dolor sit amet, consectetur adipiscing elit."},
            {"fieldA": "otherisempty", "fieldB": ""},
            {"fieldK": "dot.value"},
            {"fieldA": "valueA1", "fieldB": "valueB1"},
            {"fieldA": "valueA2", "fieldB": "valueB2"},
            {"fieldA": "foosamplebar", "fieldB": "foo"},
            {"fieldA": "c:\\test\\test.exe"},
            {"fieldA": "c:\\test\\test2.exe"},
            {"fieldA": "-parameter"},
            {"fieldA": "-not_to_be_found"},
            {"fieldA": "-"},
            {"fieldA": "Test1-endswithA"},
            {"fieldA": "Test2-endswithB"},
            {"fieldA": "Test3-endswithC"},
            {"fieldA": "Test3-endswith.ext"},
            {"ipfield": "192.168.1.1"},
            {"ipfield": "fe80:0000:0000:0000:0000:0000:0000:beef"},
            {"ipfield": "2603:1080:beef::1"},
            {"ipfield": "10.5.5.5"},
            {"ipStringField": "192.168.1.1"},  # stored as string, not as ip
            {"EventID": 4624},
            {"EventID": 4625},
            {"EventID": 7},
            {"strEventID": "4624"},  # stored as string, not as number
            {"strEventID": "4625"},
            {"mixedField": 4624},
            {"mixedField": "Abc"},
            {"mixedField": "def"},
            {"version": "2.4.31.566"},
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
        return test_data


@pytest.fixture
def tenzir_backend():
    return TenzirTQL2Backend()


@pytest.mark.skipif(tenzir_available_test() is False, reason="Tenzir not available")
class TestTenzirTQL2Connect:
    """
    Test Class for Tenzir Backend
    """

    def format_data(self, data):
        formatted_items = []
        for item in data:
            formatted_item = {}
            for key, value in item.items():
                if key == "ipfield":  # Remove quotes for IP fields
                    formatted_item[key] = value
                else:
                    formatted_item[key] = json.dumps(
                        value
                    )  # Properly escape other fields
            formatted_items.append(
                f"{{{', '.join(f'{json.dumps(k)}: {v}' for k, v in formatted_item.items())}}}"
            )
        return formatted_items

    def query_backend_hits(self, data: list, query: str, num_wanted=0):
        "Executes tenzir as subprocess to execute the query."
        formatted_data = self.format_data(data)
        result_cnt = subprocess.run(
            [
                TENZIR_EXECUTABLE,
                f"from {', '.join(formatted_data)}\n{query}\nsummarize count=count()\nwrite_json",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        # f"from {', '.join(json.dumps(item) for item in data)}\n{query}\nsummarize count=count()\nwrite_json",
        result = subprocess.run(
            [
                TENZIR_EXECUTABLE,
                f"from {', '.join(formatted_data)}\n{query}\nwrite_json",
            ],
            stdout=subprocess.PIPE,
            check=False,
        )
        # f"from {', '.join(json.dumps(item) for item in data)}\n{query}\nwrite_json",
        assert result_cnt.returncode == 0
        rjson = json.loads(result_cnt.stdout.decode("utf-8"))
        assert "count" in rjson
        assert rjson["count"] == num_wanted
        grmpf = result.stdout.decode("utf-8")
        grmpf = grmpf.replace("}\n{", "},{")
        grmpf = grmpf.replace("\n", "")
        result_json = json.loads("[" + grmpf + "]")
        return result_json

    def test_tenzir_connect_and_expression(
        self, prepare_tenzir_data, tenzir_backend: TenzirTQL2Backend
    ):
        rule = SigmaCollection.from_yaml("""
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
            """)
        query = tenzir_backend.convert(rule)[0]
        result = self.query_backend_hits(
            query=query, num_wanted=1, data=prepare_tenzir_data
        )

        assert all(
            item.get("fieldA") == "valueA" and item.get("fieldB") == "valueB"
            for item in result
        )

    def test_tenzir_or_expression(
        self, prepare_tenzir_data, tenzir_backend: TenzirTQL2Backend
    ):
        rule = SigmaCollection.from_yaml("""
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
            """)

        query = tenzir_backend.convert(rule)[0]
        result = self.query_backend_hits(
            query=query, num_wanted=1, data=prepare_tenzir_data
        )
        assert any(
            item.get("fieldA") == "valueA" and item.get("fieldB") == "valueB"
            for item in result
        )

    def test_tenzir_and_or_expression(
        self, prepare_tenzir_data, tenzir_backend: TenzirTQL2Backend
    ):
        rule = SigmaCollection.from_yaml("""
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
            """)

        query = tenzir_backend.convert(rule)[0]
        result = self.query_backend_hits(
            query=query, num_wanted=2, data=prepare_tenzir_data
        )

        assert any(
            item.get("fieldA") == "valueA1"
            or item.get("fieldA") == "valueA2"
            and item.get("fieldB") == "valueB1"
            or item.get("fieldB") == "valueB2"
            for item in result
        )

    def test_tenzir_or_and_expression(
        self, prepare_tenzir_data, tenzir_backend: TenzirTQL2Backend
    ):
        rule = SigmaCollection.from_yaml("""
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
            """)
        query = tenzir_backend.convert(rule)[0]
        result = self.query_backend_hits(
            query=query, num_wanted=2, data=prepare_tenzir_data
        )

        assert any(
            item.get("fieldA") == "valueA1"
            and item.get("fieldB") == "valueB1"
            or item.get("fieldA") == "valueA2"
            and item.get("fieldB") == "valueB2"
            for item in result
        )

    def test_tenzir_in_or_expression(
        self, prepare_tenzir_data, tenzir_backend: TenzirTQL2Backend
    ):
        rule = SigmaCollection.from_yaml("""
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
            """)

        query = tenzir_backend.convert(rule)[0]
        result = self.query_backend_hits(
            query=query, num_wanted=2, data=prepare_tenzir_data
        )

        assert any(
            item.get("fieldA") == "valueA"
            or item.get("fieldA") == "valueB"
            or item.get("fieldA") == "valueC*"
            for item in result
        )

    def test_tenzir_in_contains_expression(
        self, prepare_tenzir_data, tenzir_backend: TenzirTQL2Backend
    ):
        rule = SigmaCollection.from_yaml("""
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
                            - valueC*
                    condition: sel
            """)

        query = tenzir_backend.convert(rule)[0]
        result = self.query_backend_hits(
            query=query, num_wanted=4, data=prepare_tenzir_data
        )

        assert any(
            item.get("fieldA") == "valueA"
            or item.get("fieldA") == "valueB"
            or "valueC" in item.get("fieldA")
            for item in result
        )

    def test_tenzir_in_single_expression(
        self, prepare_tenzir_data, tenzir_backend: TenzirTQL2Backend
    ):
        rule = SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA:
                            - "-parameter"
                    condition: sel
            """)

        query = tenzir_backend.convert(rule)[0]
        result = self.query_backend_hits(
            query=query, num_wanted=1, data=prepare_tenzir_data
        )

        assert all(item.get("fieldA") == "-parameter" for item in result)

    def test_tenzir_in_single_expression_contains(
        self, prepare_tenzir_data, tenzir_backend: TenzirTQL2Backend
    ):
        rule = SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA|contains:
                            - "-parameter"
                    condition: sel
            """)

        query = tenzir_backend.convert(rule)[0]
        result = self.query_backend_hits(
            query=query, num_wanted=1, data=prepare_tenzir_data
        )

        assert all(item.get("fieldA") == "-parameter" for item in result)

    def test_tenzir_regex_query(
        self, prepare_tenzir_data, tenzir_backend: TenzirTQL2Backend
    ):
        rule = SigmaCollection.from_yaml("""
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
            """)

        query = tenzir_backend.convert(rule)[0]
        result = self.query_backend_hits(
            query=query, num_wanted=1, data=prepare_tenzir_data
        )

        assert all(
            item.get("fieldB") == "foo" and re.match(r"foo.*bar", item.get("fieldA"))
            for item in result
        )

    def test_tenzir_cidr_query(
        self, prepare_tenzir_data, tenzir_backend: TenzirTQL2Backend
    ):
        rule = SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        ipfield|cidr: 192.168.0.0/16
                    condition: sel
            """)

        query = tenzir_backend.convert(rule)[0]
        result = self.query_backend_hits(
            query=query, num_wanted=1, data=prepare_tenzir_data
        )

        assert all(
            ipaddress.ip_address(item.get("ipfield"))
            in ipaddress.ip_network("192.168.0.0/16")
            for item in result
        )

    # def test_tenzir_field_name_with_whitespace(
    #     self, prepare_tenzir_data, tenzir_backend: TenzirTQL2Backend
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
    #     self.query_backend_hits(query=query, num_wanted=1, data=prepare_tenzir_data)

    def test_tenzir_value_escaping(
        self, prepare_tenzir_data, tenzir_backend: TenzirTQL2Backend
    ):
        rule = SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA: 'c:\\test\\test.exe'
                    condition: sel
            """)

        query = tenzir_backend.convert(rule)[0]
        self.query_backend_hits(query=query, num_wanted=1, data=prepare_tenzir_data)

    def test_tenzir_tolower(
        self, prepare_tenzir_data, tenzir_backend: TenzirTQL2Backend
    ):
        rule = SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA.to_lower(): 'ValueA'
                    condition: sel
            """)
        query = tenzir_backend.convert(rule)[0]
        self.query_backend_hits(query=query, num_wanted=1, data=prepare_tenzir_data)

    def test_tenzir_tolower_escaping(
        self, prepare_tenzir_data, tenzir_backend: TenzirTQL2Backend
    ):
        rule = SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA.to_lower(): 'c:\\test\\test.exe'
                    condition: sel
            """)
        query = tenzir_backend.convert(rule)[0]
        self.query_backend_hits(query=query, num_wanted=1, data=prepare_tenzir_data)

    def test_tenzir_wildcard_match_expression(
        self, prepare_tenzir_data, tenzir_backend: TenzirTQL2Backend
    ):
        rule = SigmaCollection.from_yaml("""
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
            """)

        query = tenzir_backend.convert(rule)[0]
        result = self.query_backend_hits(
            query=query, num_wanted=1, data=prepare_tenzir_data
        )

        assert all(
            item.get("fieldA")
            == "Lorem ipsum dolor sit amet, consectetur adipiscing elit."
            for item in result
        )

    def test_tenzir_endswith_regex_expression(
        self, prepare_tenzir_data, tenzir_backend: TenzirTQL2Backend
    ):
        rule = SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel1:
                            fieldA|endswith:
                                - "endswithA"
                                - "endswithB"
                                - "endswithC"
                                - "endswith.ext"
                        condition: 1 of sel*
                """)

        query = tenzir_backend.convert(rule)[0]
        result = self.query_backend_hits(
            query=query, num_wanted=4, data=prepare_tenzir_data
        )
        assert any(
            item.get("fieldA").endswith("endswithA")
            or item.get("fieldA").endswith("endswithB")
            or item.get("fieldA").endswith("endswithC")
            or item.get("fieldA").endswith("endswith.ext")
            for item in result
        )

    @pytest.mark.parametrize(
        "detection, field, expected",
        [
            # numbers are searched as numbers, without to_lower()
            ("EventID: 4624", "EventID", [4624]),
            ("EventID: [4624, 4625]", "EventID", [4624, 4625]),
            # types follow Tenzir's typing: number vs. string do not clash silently
            ("strEventID: '4624'", "strEventID", ["4624"]),
            ("strEventID: ['4624', '4625']", "strEventID", ["4624", "4625"]),
            ("strEventID: 4624", "strEventID", []),
            ("EventID: '4624'", "EventID", []),
            # mixed lists are split by type
            ("mixedField: [4624, 'abc']", "mixedField", [4624, "Abc"]),
            # IP addresses are searched as ip, not as quoted strings
            ("ipfield: 192.168.1.1", "ipfield", ["192.168.1.1"]),
            ("ipfield: '2603:1080:beef::1'", "ipfield", ["2603:1080:beef::1"]),
            (
                "ipfield: 'FE80::BEEF'",
                "ipfield",
                ["fe80::beef"],
            ),
            (
                "ipfield: ['192.168.1.1', '10.5.5.5']",
                "ipfield",
                ["192.168.1.1", "10.5.5.5"],
            ),
            ("ipfield: ['10.5.5.5', 'nomatch']", "ipfield", ["10.5.5.5"]),
            # an ip in the rule does not match a field stored as string
            ("ipStringField: 192.168.1.1", "ipStringField", []),
            # version numbers are no ip addresses and stay strings
            ("version: '2.4.31.566'", "version", ["2.4.31.566"]),
        ],
    )
    def test_tenzir_value_types(
        self,
        prepare_tenzir_data,
        tenzir_backend: TenzirTQL2Backend,
        detection: str,
        field: str,
        expected: list,
    ):
        rule = SigmaCollection.from_yaml(f"""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        {detection}
                    condition: sel
            """)

        query = tenzir_backend.convert(rule)[0]
        result = self.query_backend_hits(
            query=query, num_wanted=len(expected), data=prepare_tenzir_data
        )

        assert sorted(str(item.get(field)) for item in result) == sorted(
            str(value) for value in expected
        )
