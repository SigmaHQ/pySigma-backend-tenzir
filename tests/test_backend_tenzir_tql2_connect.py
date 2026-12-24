# DCSO - pySigma-backend-tenzir
# Copyright (c) 2024-2026 DCSO GmbH

import ipaddress
import json
import os
import re
import shlex
import subprocess
from pathlib import Path

import pytest
from sigma.collection import SigmaCollection

from sigma.backends.tenzir import TenzirTQL2Backend

TENZIR_EXECUTABLE = "/opt/tenzir/bin/tenzir"
# Command used to run Tenzir, e.g. "docker exec tenzir tenzir" for a Tenzir container started with:
#   docker run -d --name tenzir --entrypoint sleep tenzir/tenzir infinity
# Defaults to a local installation in /opt/tenzir.
TENZIR_COMMAND = shlex.split(os.environ.get("TENZIR_COMMAND") or TENZIR_EXECUTABLE)
# If set (as in CI), the tests fail instead of being skipped when Tenzir is not available.
TENZIR_REQUIRED = bool(os.environ.get("TENZIR_REQUIRED"))


def tenzir_available_test():
    if not os.environ.get("TENZIR_COMMAND"):
        return Path(TENZIR_EXECUTABLE).is_file()
    try:
        result = subprocess.run(
            [*TENZIR_COMMAND, "version"],
            capture_output=True,
            check=False,
            timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


TENZIR_AVAILABLE = tenzir_available_test()


@pytest.fixture(scope="class", name="prepare_tenzir_data")
def fixture_prepare_test_data():
    if TENZIR_AVAILABLE:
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
    pytest.fail(f"Tenzir not available with command: {shlex.join(TENZIR_COMMAND)}")


@pytest.fixture
def tenzir_backend():
    return TenzirTQL2Backend()


@pytest.mark.skipif(not TENZIR_AVAILABLE and not TENZIR_REQUIRED, reason="Tenzir not available")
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
                    formatted_item[key] = json.dumps(value)  # Properly escape other fields
            formatted_items.append(
                f"{{{', '.join(f'{json.dumps(k)}: {v}' for k, v in formatted_item.items())}}}"
            )
        return formatted_items

    def query_backend_hits(self, data: list, query: str, num_wanted=0):
        "Executes tenzir as subprocess to execute the query."
        formatted_data = self.format_data(data)
        result_cnt = subprocess.run(
            [
                *TENZIR_COMMAND,
                f"from {', '.join(formatted_data)}\n{query}\nsummarize count=count()\nwrite_json",
            ],
            capture_output=True,
            check=False,
        )
        # f"from {', '.join(json.dumps(item) for item in data)}\n{query}\nsummarize count=count()\nwrite_json",
        result = subprocess.run(
            [
                *TENZIR_COMMAND,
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
        result = self.query_backend_hits(query=query, num_wanted=1, data=prepare_tenzir_data)

        assert all(
            item.get("fieldA") == "valueA" and item.get("fieldB") == "valueB" for item in result
        )

    def test_tenzir_or_expression(self, prepare_tenzir_data, tenzir_backend: TenzirTQL2Backend):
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
        result = self.query_backend_hits(query=query, num_wanted=1, data=prepare_tenzir_data)
        assert any(
            item.get("fieldA") == "valueA" and item.get("fieldB") == "valueB" for item in result
        )

    def test_tenzir_and_or_expression(self, prepare_tenzir_data, tenzir_backend: TenzirTQL2Backend):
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
        result = self.query_backend_hits(query=query, num_wanted=2, data=prepare_tenzir_data)

        assert any(
            item.get("fieldA") == "valueA1"
            or item.get("fieldA") == "valueA2"
            and item.get("fieldB") == "valueB1"
            or item.get("fieldB") == "valueB2"
            for item in result
        )

    def test_tenzir_or_and_expression(self, prepare_tenzir_data, tenzir_backend: TenzirTQL2Backend):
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
        result = self.query_backend_hits(query=query, num_wanted=2, data=prepare_tenzir_data)

        assert any(
            item.get("fieldA") == "valueA1"
            and item.get("fieldB") == "valueB1"
            or item.get("fieldA") == "valueA2"
            and item.get("fieldB") == "valueB2"
            for item in result
        )

    def test_tenzir_in_or_expression(self, prepare_tenzir_data, tenzir_backend: TenzirTQL2Backend):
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
        result = self.query_backend_hits(query=query, num_wanted=2, data=prepare_tenzir_data)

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
        result = self.query_backend_hits(query=query, num_wanted=4, data=prepare_tenzir_data)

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
        result = self.query_backend_hits(query=query, num_wanted=1, data=prepare_tenzir_data)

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
        result = self.query_backend_hits(query=query, num_wanted=1, data=prepare_tenzir_data)

        assert all(item.get("fieldA") == "-parameter" for item in result)

    def test_tenzir_regex_query(self, prepare_tenzir_data, tenzir_backend: TenzirTQL2Backend):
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
        result = self.query_backend_hits(query=query, num_wanted=1, data=prepare_tenzir_data)

        assert all(
            item.get("fieldB") == "foo" and re.match(r"foo.*bar", item.get("fieldA"))
            for item in result
        )

    def test_tenzir_cidr_query(self, prepare_tenzir_data, tenzir_backend: TenzirTQL2Backend):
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
        result = self.query_backend_hits(query=query, num_wanted=1, data=prepare_tenzir_data)

        assert all(
            ipaddress.ip_address(item.get("ipfield")) in ipaddress.ip_network("192.168.0.0/16")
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

    def test_tenzir_value_escaping(self, prepare_tenzir_data, tenzir_backend: TenzirTQL2Backend):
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

    def test_tenzir_tolower(self, prepare_tenzir_data, tenzir_backend: TenzirTQL2Backend):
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

    def test_tenzir_tolower_escaping(self, prepare_tenzir_data, tenzir_backend: TenzirTQL2Backend):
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
        result = self.query_backend_hits(query=query, num_wanted=1, data=prepare_tenzir_data)

        assert all(
            item.get("fieldA") == "Lorem ipsum dolor sit amet, consectetur adipiscing elit."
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
        result = self.query_backend_hits(query=query, num_wanted=4, data=prepare_tenzir_data)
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


MATCH_TEST_DATA = [
    {
        "id": 1,
        "fieldA": "valueA",
        "fieldB": "valueB",
        "num": 10,
        "text": "valueA",
        "image": "C:\\Windows\\System32\\cmd.exe",
        "commandline": "cmd.exe /c whoami && hostname",
        "quote": "it's",
        "dquote": 'say "hi"',
        "field name": "spaced",
    },
    {
        "id": 2,
        "fieldA": "valueA",
        "fieldB": "other",
        "num": 3,
        "text": "xx valueA yy",
        "image": "C:\\Program Files\\App\\app.exe",
        "commandline": "app.exe whoami",
        "quote": "its",
    },
    {
        "id": 3,
        "fieldA": "valueC",
        "fieldB": "valueB",
        "text": "valuXYA",
        "image": "C:\\Windows\\System32\\cmdXexe",
        "casefield": "MixedCase",
        "Image-Name": "C:\\Temp\\Evil.exe",
        "@ts": "t1",
        "if": "kw",
        "nested": {"b-c": "deep"},
    },
    {
        "id": 4,
        "fieldA": "valueA",
        "text": "star*",
    },
    {
        "id": 5,
        "fieldB": "neutral",
        "dl": 'a.hta"',
        "script": "run.ps1",
        "regkey": "HKLM\\Amsi\\{AAAA}",
    },
    {
        "id": 6,
        "fieldB": "neutral",
        "dl": 'a.dat"',
        "script": "runaxps1",
        "regkey": "HKLM\\Amsi\\AAAA",
    },
    {
        "id": 7,
        "fieldB": "neutral",
        "dl": "a.hta",
        "script": "mod.psm1",
        "regkey": "HKLM\\Amsi\\x{AAAA}y",
    },
]


def tenzir_matching_ids(query: str) -> set:
    """Run the query in Tenzir on MATCH_TEST_DATA and return the ids of the matched events."""
    events = ", ".join(
        "{" + ", ".join(f"{json.dumps(k)}: {json.dumps(v)}" for k, v in event.items()) + "}"
        for event in MATCH_TEST_DATA
    )
    result = subprocess.run(
        [*TENZIR_COMMAND, f"from {events}\n{query}\nselect id\nwrite_json"],
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, f"Tenzir failed for query:\n{query}\n{result.stderr.decode()}"
    output = result.stdout.decode("utf-8").replace("}\n{", "},{").replace("\n", "")
    return {event["id"] for event in json.loads("[" + output + "]")}


@pytest.mark.skipif(not TENZIR_AVAILABLE and not TENZIR_REQUIRED, reason="Tenzir not available")
@pytest.mark.parametrize(
    "detection,expected",
    [
        pytest.param(
            """
        sel:
            fieldB: valueB
        condition: not sel
""",
            {2, 4, 5, 6, 7},
            id="not-missing-field",
        ),
        pytest.param(
            """
        sel:
            fieldA: valueA
        filter:
            fieldB: valueB
        condition: sel and not filter
""",
            {2, 4},
            id="not-filter-missing-field",
        ),
        pytest.param(
            """
        sel:
            fieldB|endswith: b
        condition: not sel
""",
            {2, 4, 5, 6, 7},
            id="not-endswith-missing-field",
        ),
        pytest.param(
            """
        sel:
            fieldB|contains:
                - alu
                - xyz
        condition: not sel
""",
            {2, 4, 5, 6, 7},
            id="not-contains-list-missing-field",
        ),
        pytest.param(
            """
        sel:
            num|gt: 5
        condition: not sel
""",
            {2, 3, 4, 5, 6, 7},
            id="not-compare-missing-field",
        ),
        pytest.param(
            """
        sel:
            fieldB|cidr: 10.0.0.0/8
        condition: not sel
""",
            {1, 2, 3, 4, 5, 6, 7},
            id="not-cidr-missing-field",
        ),
        pytest.param(
            """
        sel:
            fieldB:
                - other
                - null
        condition: sel
""",
            {2, 4},
            id="or-value-or-null",
        ),
        pytest.param(
            """
        sel1:
            fieldB: other
        sel2:
            fieldB|exists: false
        condition: 1 of sel*
""",
            {2, 4},
            id="or-value-or-not-exists",
        ),
        pytest.param(
            """
        sel1:
            fieldB: other
        sel2:
            fieldB: valueB
        condition: sel1 or not sel2
""",
            {2, 4, 5, 6, 7},
            id="or-value-or-not-same-field",
        ),
        pytest.param(
            """
        sel:
            Image-Name|endswith: '\\evil.exe'
        condition: sel
""",
            {3},
            id="field-name-with-dash",
        ),
        pytest.param(
            """
        sel:
            '@ts': t1
        condition: sel
""",
            {3},
            id="field-name-with-at",
        ),
        pytest.param(
            """
        sel:
            if: kw
        condition: sel
""",
            {3},
            id="field-name-keyword",
        ),
        pytest.param(
            """
        sel:
            nested.b-c: deep
        condition: sel
""",
            {3},
            id="nested-field-name-with-dash",
        ),
        pytest.param(
            """
        sel1:
            fieldB: other
        sel2:
            text|startswith: star
        condition: 1 of sel*
""",
            {2, 4},
            id="or-different-fields",
        ),
        pytest.param(
            """
        sel:
            text: 'val*A'
        condition: sel
""",
            {1, 3},
            id="wildcard-anchored",
        ),
        pytest.param(
            """
        sel:
            text: 'valu?A'
        condition: sel
""",
            {1},
            id="wildcard-single-char",
        ),
        pytest.param(
            """
        sel:
            image: 'c:\\windows\\\\*\\cmd.exe'
        condition: sel
""",
            {1},
            id="wildcard-with-backslash-and-dot",
        ),
        pytest.param(
            """
        sel:
            text: 'star\\*'
        condition: sel
""",
            {4},
            id="escaped-wildcard",
        ),
        pytest.param(
            """
        sel:
            fieldB|re: '^VALUEB$'
        condition: sel
""",
            set(),
            id="regex-case-sensitive",
        ),
        pytest.param(
            """
        sel:
            fieldB|re|i: '^VALUEB$'
        condition: sel
""",
            {1, 3},
            id="regex-case-insensitive",
        ),
        pytest.param(
            """
        sel:
            image|re: '\\\\System\\d+\\\\cmd\\.exe$'
        condition: sel
""",
            {1},
            id="regex-with-backslash",
        ),
        pytest.param(
            """
        sel:
            dquote|re: 'say "hi"'
        condition: sel
""",
            {1},
            id="regex-with-double-quote",
        ),
        pytest.param(
            """
        sel:
            dquote: 'say "hi"'
        condition: sel
""",
            {1},
            id="double-quote-in-value",
        ),
        pytest.param(
            """
        sel:
            dquote|endswith:
                - 'HI"'
                - 'nomatch'
        condition: sel
""",
            {1},
            id="endswith-list-with-double-quote",
        ),
        pytest.param(
            """
        sel:
            script|endswith:
                - '.ps1'
                - '.psm1'
        condition: sel
""",
            {5, 7},
            id="endswith-list-escapes-dot",
        ),
        pytest.param(
            """
        sel:
            regkey|endswith:
                - '\\{AAAA}'
                - 'nomatch'
        condition: sel
""",
            {5},
            id="endswith-list-with-braces",
        ),
        pytest.param(
            """
        sel:
            dl|contains:
                - '.dat"'
                - '.hta"'
        condition: sel
""",
            {5, 6},
            id="contains-list-with-double-quote",
        ),
        pytest.param(
            """
        sel:
            dl|endswith:
                - '.hta"'
                - 'nomatch'
        condition: sel
""",
            {5},
            id="endswith-list-with-double-quote-and-dot",
        ),
        pytest.param(
            """
        sel:
            quote: "it's"
        condition: sel
""",
            {1},
            id="single-quote-in-value",
        ),
        pytest.param(
            """
        sel:
            image|endswith: '\\\\cmd.exe'
        condition: sel
""",
            {1},
            id="endswith-backslash",
        ),
        pytest.param(
            """
        sel:
            casefield: mixedcase
        condition: sel
""",
            {3},
            id="case-insensitive-equals",
        ),
        pytest.param(
            """
        sel:
            casefield|cased: mixedcase
        condition: sel
""",
            set(),
            id="cased-equals-no-match",
        ),
        pytest.param(
            """
        sel:
            num|lte: 3
        condition: sel
""",
            {2},
            id="compare-lte",
        ),
        pytest.param(
            """
        sel:
            field name: spaced
        condition: sel
""",
            {1},
            id="field-with-space",
        ),
        pytest.param(
            """
        keywords:
            - whoami
        condition: keywords
""",
            {1, 2},
            id="keywords",
        ),
        pytest.param(
            """
        sel:
            field name|endswith:
                - ACED
                - nomatch
        condition: sel
""",
            {1},
            id="field-with-space-endswith-list",
        ),
        pytest.param(
            """
        sel:
            field name|exists: true
        condition: sel
""",
            {1},
            id="field-with-space-exists",
        ),
        pytest.param(
            """
        keywords:
            - 'system32\\cmd.exe'
            - 'SAY "HI"'
        condition: keywords
""",
            {1},
            id="keywords-with-backslash-and-quote",
        ),
        pytest.param(
            """
        keywords:
            - 10
        condition: keywords
""",
            {1},
            id="keywords-number",
        ),
        pytest.param(
            """
        sel:
            casefield|contains|cased: edCa
        condition: sel
""",
            {3},
            id="cased-contains",
        ),
        pytest.param(
            """
        sel:
            casefield|contains|cased: edca
        condition: sel
""",
            set(),
            id="cased-contains-no-match",
        ),
    ],
)
def test_tenzir_query_matches(tenzir_backend: TenzirTQL2Backend, detection: str, expected: set):
    if not TENZIR_AVAILABLE:
        pytest.fail(f"Tenzir not available with command: {shlex.join(TENZIR_COMMAND)}")
    rule = SigmaCollection.from_yaml(f"""
title: Test
status: test
logsource:
    category: test_category
    product: test_product
detection:
{detection}
""")
    query = tenzir_backend.convert(rule)[0]
    assert tenzir_matching_ids(query) == expected


@pytest.mark.skipif(not TENZIR_AVAILABLE and not TENZIR_REQUIRED, reason="Tenzir not available")
def test_tenzir_cased_contains_without_warnings(tenzir_backend: TenzirTQL2Backend):
    """|cased|contains uses no deprecated function and no field access without '?'."""
    rule = SigmaCollection.from_yaml("""
title: Test
status: test
logsource:
    category: test_category
    product: test_product
detection:
    sel:
        casefield|contains|cased: edCa
    condition: sel
""")
    query = tenzir_backend.convert(rule)[0]
    events = ", ".join(json.dumps(event) for event in MATCH_TEST_DATA)
    result = subprocess.run(
        [*TENZIR_COMMAND, f"from {events}\n{query}\nselect id\nwrite_json"],
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0
    assert json.loads(result.stdout) == {"id": 3}
    assert "warning" not in result.stderr.decode()


@pytest.mark.skipif(not TENZIR_AVAILABLE and not TENZIR_REQUIRED, reason="Tenzir not available")
def test_tenzir_cidr_ipv6(tenzir_backend: TenzirTQL2Backend):
    rule = SigmaCollection.from_yaml("""
title: Test
status: test
logsource:
    category: test_category
    product: test_product
detection:
    sel:
        ip|cidr: fe80::/10
    condition: sel
""")
    query = tenzir_backend.convert(rule)[0]
    result = subprocess.run(
        [
            *TENZIR_COMMAND,
            f"from {{id: 1, ip: fe80::1}}, {{id: 2, ip: 2001:db8::1}}\n{query}\nselect id\nwrite_json",
        ],
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr.decode()
    assert json.loads(result.stdout) == {"id": 1}
