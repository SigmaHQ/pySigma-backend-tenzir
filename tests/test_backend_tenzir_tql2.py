# DCSO - pySigma-backend-tenzir
# Copyright (c) 2024-2026 DCSO GmbH

import textwrap

import pytest
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError

from sigma.backends.tenzir import TenzirTQL2Backend


@pytest.fixture
def tenzir_backend():
    return TenzirTQL2Backend()


# TODO: implement tests for some basic queries and their expected results.
def test_tenzir_and_expression(tenzir_backend: TenzirTQL2Backend):
    assert (
        tenzir_backend.convert(SigmaCollection.from_yaml("""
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
        """))
        == [
            'where fieldA? != null and fieldB? != null\n_sigma_lower = {fieldA: fieldA?.to_lower(), fieldB: fieldB?.to_lower()}\nwhere _sigma_lower.fieldA == "valuea" and _sigma_lower.fieldB == "valueb"\ndrop _sigma_lower'
        ]
    )


def test_tenzir_or_expression(tenzir_backend: TenzirTQL2Backend):
    assert (
        tenzir_backend.convert(SigmaCollection.from_yaml("""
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
        """))
        == [
            '_sigma_lower = {fieldA: fieldA?.to_lower(), fieldB: fieldB?.to_lower()}\nwhere _sigma_lower.fieldA == "valuea" or _sigma_lower.fieldB == "valueb"\ndrop _sigma_lower'
        ]
    )


def test_tenzir_and_or_expression(tenzir_backend: TenzirTQL2Backend):
    assert (
        tenzir_backend.convert(SigmaCollection.from_yaml("""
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
        """))
        == [
            'where fieldA? != null and fieldB? != null\n_sigma_lower = {fieldA: fieldA?.to_lower(), fieldB: fieldB?.to_lower()}\nwhere (_sigma_lower.fieldA in ["valuea1", "valuea2"]) and (_sigma_lower.fieldB in ["valueb1", "valueb2"])\ndrop _sigma_lower'
        ]
    )


def test_tenzir_or_and_expression(tenzir_backend: TenzirTQL2Backend):
    assert (
        tenzir_backend.convert(SigmaCollection.from_yaml("""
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
        """))
        == [
            '_sigma_lower = {fieldA: fieldA?.to_lower(), fieldB: fieldB?.to_lower()}\nwhere _sigma_lower.fieldA == "valuea1" and _sigma_lower.fieldB == "valueb1" or _sigma_lower.fieldA == "valuea2" and _sigma_lower.fieldB == "valueb2"\ndrop _sigma_lower'
        ]
    )


def test_tenzir_or_and_not_expression(tenzir_backend: TenzirTQL2Backend):
    assert (
        tenzir_backend.convert(SigmaCollection.from_yaml("""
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
        """))
        == [
            'where fieldA? != null and fieldB? != null\n_sigma_lower = {fieldA: fieldA?.to_lower(), fieldB: fieldB?.to_lower()}\nwhere _sigma_lower.fieldA == "valuea1" and _sigma_lower.fieldB == "valueb1" and not ((_sigma_lower.fieldA == "valuea2" and _sigma_lower.fieldB == "valueb2") else false)\ndrop _sigma_lower'
        ]
    )


def test_tenzir_in_expression(tenzir_backend: TenzirTQL2Backend):
    assert (
        tenzir_backend.convert(SigmaCollection.from_yaml("""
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
        """))
        == [
            'where fieldA? != null\n_sigma_lower = {fieldA: fieldA?.to_lower()}\nwhere _sigma_lower.fieldA in ["valuea", "valueb", "valuec"]\ndrop _sigma_lower'
        ]
    )


def test_tenzir_in_contains_expression(tenzir_backend: TenzirTQL2Backend):
    assert (
        tenzir_backend.convert(SigmaCollection.from_yaml("""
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
        """))
        == [
            'where fieldA? != null\n_sigma_lower = {fieldA: fieldA?.to_lower()}\nwhere "valuea" in _sigma_lower.fieldA or "valueb" in _sigma_lower.fieldA\ndrop _sigma_lower'
        ]
    )


def test_tenzir_in_contains_wildcard_expression(tenzir_backend: TenzirTQL2Backend):
    assert (
        tenzir_backend.convert(SigmaCollection.from_yaml("""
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
        """))
        == [
            'where fieldA? != null\n_sigma_lower = {fieldA: fieldA?.to_lower()}\nwhere "valuea" in _sigma_lower.fieldA or "valueb" in _sigma_lower.fieldA\ndrop _sigma_lower'
        ]
    )


def test_tenzir_regex_query(tenzir_backend: TenzirTQL2Backend):
    assert (
        tenzir_backend.convert(SigmaCollection.from_yaml("""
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
        """))
        == [
            'where fieldA? != null and fieldB? != null\n_sigma_lower = {fieldB: fieldB?.to_lower()}\nwhere fieldA?.match_regex("foo.*bar") and _sigma_lower.fieldB == "foo"\ndrop _sigma_lower'
        ]
    )


def test_tenzir_cidr_query(tenzir_backend: TenzirTQL2Backend):
    assert tenzir_backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    field|cidr: 192.168.0.0/16
                condition: sel
        """)) == ["where field? != null\nwhere field? in 192.168.0.0/16"]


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
        tenzir_backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: 'c:\\test\\test.exe'
                condition: sel
        """))
        == [
            'where fieldA? != null\n_sigma_lower = {fieldA: fieldA?.to_lower()}\nwhere _sigma_lower.fieldA == "c:\\\\test\\\\test.exe"\ndrop _sigma_lower'
        ]
    )


def test_tenzir_tolower(tenzir_backend: TenzirTQL2Backend):
    assert (
        tenzir_backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA.to_lower(): 'ValueA'
                condition: sel
        """))
        == [
            'where fieldA? != null\n_sigma_lower = {fieldA: fieldA?.to_lower()}\nwhere _sigma_lower.fieldA == "valuea"\ndrop _sigma_lower'
        ]
    )


def test_tenzir_tolower_escaping(tenzir_backend: TenzirTQL2Backend):
    assert (
        tenzir_backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA.to_lower(): 'c:\\test\\test.exe'
                condition: sel
        """))
        == [
            'where fieldA? != null\n_sigma_lower = {fieldA: fieldA?.to_lower()}\nwhere _sigma_lower.fieldA == "c:\\\\test\\\\test.exe"\ndrop _sigma_lower'
        ]
    )


def test_tenzir_onlynum_toint(tenzir_backend: TenzirTQL2Backend):
    assert (
        tenzir_backend.convert(SigmaCollection.from_yaml("""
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
        """))
        == [
            'where fieldA? != null and fieldB? != null\n_sigma_lower = {fieldB: fieldB?.to_lower()}\nwhere fieldA? == 12345 and _sigma_lower.fieldB == "67890"\ndrop _sigma_lower'
        ]
    )


def test_tenzir_and_expression_cased(tenzir_backend: TenzirTQL2Backend):
    assert tenzir_backend.convert(SigmaCollection.from_yaml("""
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
        """)) == ['where fieldA? == "valueA" and fieldB? == "valueB"']


def test_tenzir_wildcard_match_expression(tenzir_backend: TenzirTQL2Backend):
    assert (
        tenzir_backend.convert(SigmaCollection.from_yaml("""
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
            """))
        == [
            'where fieldA? != null\n_sigma_lower = {fieldA: fieldA?.to_lower()}\nwhere _sigma_lower.fieldA.match_regex("(?s)^.*lorem.*dolor.*$")\ndrop _sigma_lower'
        ]
    )


def test_tenzir_field_null_check_enabled():
    """Test that field existence checks can be enabled for all field expressions"""
    # Create backend with field null check enabled
    backend_with_check = TenzirTQL2Backend()
    backend_with_check.add_field_null_check = True

    result = backend_with_check.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    EventID: 4624
                condition: sel
        """))

    # Should include separate null checks for the field
    assert len(result) == 1
    query = result[0]
    lines = query.split("\n")
    # First line should be null check, last line should be the main query
    assert any("EventID? != null" in line for line in lines)
    assert any("EventID? == 4624" in line for line in lines)


def test_tenzir_field_null_check_string_value():
    """Test field null check with string values"""
    backend_with_check = TenzirTQL2Backend()
    backend_with_check.add_field_null_check = True

    result = backend_with_check.convert(SigmaCollection.from_yaml("""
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
        """))

    # Should include null checks for both fields (deduplicated)
    assert len(result) == 1
    query = result[0]
    lines = query.split("\n")

    # Should have null checks for each unique field in separate lines
    assert any("fieldA? != null" in line for line in lines)
    assert any("fieldB? != null" in line for line in lines)
    # Main query should also be present
    assert any('_sigma_lower.fieldA == "valuea"' in line for line in lines)
    assert any('_sigma_lower.fieldB == "valueb"' in line for line in lines)


def test_tenzir_field_null_check_deduplication():
    """Test that null checks are deduplicated when same field appears multiple times"""
    backend_with_check = TenzirTQL2Backend()
    backend_with_check.add_field_null_check = True

    result = backend_with_check.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    EventID:
                        - 4624
                        - 4625
                condition: sel
        """))

    assert len(result) == 1
    query = result[0]
    lines = query.split("\n")

    # Count how many "EventID != null" lines there are - should be exactly 1
    null_check_lines = [line for line in lines if "EventID? != null" in line]
    assert len(null_check_lines) == 1


def test_tenzir_endswith_list_to_regex(tenzir_backend: TenzirTQL2Backend):
    """Test that endswith with a list is optimized into a single regex match."""
    assert (
        tenzir_backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|endswith:
                        - "endswithA"
                        - "endswithB"
                        - "endswithC"
                        - "endswith.ext"
                        - 'endswith\\foo'
                condition: sel
        """))
        == [
            'where fieldA? != null\n_sigma_lower = {fieldA: fieldA?.to_lower()}\nwhere _sigma_lower.fieldA?.match_regex("(?i)(endswithA|endswithB|endswithC|endswith\\\\.ext|endswith\\\\\\\\foo)$")\ndrop _sigma_lower'
        ]
    )


_LOWER = "where fieldA? != null\n_sigma_lower = {fieldA: fieldA?.to_lower()}\n"


@pytest.mark.parametrize(
    "modifier, expected",
    [
        (
            "startswith",
            _LOWER
            + 'where _sigma_lower.fieldA.starts_with("value", ignore_case=true)\ndrop _sigma_lower',
        ),
        (
            "endswith",
            _LOWER
            + 'where _sigma_lower.fieldA.ends_with("value", ignore_case=true)\ndrop _sigma_lower',
        ),
        (
            "contains",
            _LOWER + 'where "value" in _sigma_lower.fieldA\ndrop _sigma_lower',
        ),
        ("startswith|cased", 'where fieldA?.starts_with("Value")'),
        ("endswith|cased", 'where fieldA?.ends_with("Value")'),
        ("contains|cased", 'where fieldA?.contains("Value")'),
    ],
)
def test_tenzir_string_match_modifiers(
    tenzir_backend: TenzirTQL2Backend, modifier: str, expected: str
):
    rule = f"""
        title: Test
        status: test
        logsource:
            category: test_category
            product: test_product
        detection:
            sel:
                fieldA|{modifier}: Value
            condition: sel
    """
    assert tenzir_backend.convert(SigmaCollection.from_yaml(rule)) == [expected]


@pytest.mark.parametrize(
    "values, expected",
    [
        # numeric lists must not be lowercased (to_lower() yields null for numbers)
        ("[4624, 4625]", "where fieldA? != null\nwhere fieldA? in [4624, 4625]"),
        # quoted digits are strings in Sigma and stay strings
        (
            "['4624', '4625']",
            'where fieldA? != null\n_sigma_lower = {fieldA: fieldA?.to_lower()}\nwhere _sigma_lower.fieldA in ["4624", "4625"]\ndrop _sigma_lower',
        ),
        # mixed lists are split by type, only strings get to_lower()
        (
            "[4624, 'Abc']",
            'where fieldA? != null\n_sigma_lower = {fieldA: fieldA?.to_lower()}\nwhere (fieldA? == 4624 or _sigma_lower.fieldA == "abc")\ndrop _sigma_lower',
        ),
        (
            "[4624, 4625, 'Abc', 'Def']",
            'where fieldA? != null\n_sigma_lower = {fieldA: fieldA?.to_lower()}\nwhere (fieldA? in [4624, 4625] or _sigma_lower.fieldA in ["abc", "def"])\ndrop _sigma_lower',
        ),
        # pure string lists keep the old behaviour
        (
            "['Abc', 'Def']",
            'where fieldA? != null\n_sigma_lower = {fieldA: fieldA?.to_lower()}\nwhere _sigma_lower.fieldA in ["abc", "def"]\ndrop _sigma_lower',
        ),
    ],
)
def test_tenzir_in_list_value_types(tenzir_backend: TenzirTQL2Backend, values: str, expected: str):
    rule = f"""
        title: Test
        status: test
        logsource:
            category: test_category
            product: test_product
        detection:
            sel:
                fieldA: {values}
            condition: sel
    """
    assert tenzir_backend.convert(SigmaCollection.from_yaml(rule)) == [expected]


@pytest.mark.parametrize(
    "values, expected",
    [
        ("192.168.1.1", "where fieldA? != null\nwhere fieldA? == 192.168.1.1"),
        ("'::1'", "where fieldA? != null\nwhere fieldA? == ::1"),
        (
            "'2001:DB8::FF00:42:8329'",
            "where fieldA? != null\nwhere fieldA? == 2001:db8::ff00:42:8329",
        ),
        (
            "['10.0.0.1', '10.0.0.2']",
            "where fieldA? != null\nwhere fieldA? in [10.0.0.1, 10.0.0.2]",
        ),
        (
            "['10.0.0.1', 'Host']",
            'where fieldA? != null\n_sigma_lower = {fieldA: fieldA?.to_lower()}\nwhere (fieldA? == 10.0.0.1 or _sigma_lower.fieldA == "host")\ndrop _sigma_lower',
        ),
        # not IP addresses: version numbers, out-of-range octets, scoped IPv6
        (
            "'2.4.31.566'",
            'where fieldA? != null\n_sigma_lower = {fieldA: fieldA?.to_lower()}\nwhere _sigma_lower.fieldA == "2.4.31.566"\ndrop _sigma_lower',
        ),
        (
            "'1.2.3'",
            'where fieldA? != null\n_sigma_lower = {fieldA: fieldA?.to_lower()}\nwhere _sigma_lower.fieldA == "1.2.3"\ndrop _sigma_lower',
        ),
        (
            "'fe80::1%eth0'",
            'where fieldA? != null\n_sigma_lower = {fieldA: fieldA?.to_lower()}\nwhere _sigma_lower.fieldA == "fe80::1%eth0"\ndrop _sigma_lower',
        ),
    ],
)
def test_tenzir_ip_literals(tenzir_backend: TenzirTQL2Backend, values: str, expected: str):
    rule = f"""
        title: Test
        status: test
        logsource:
            category: test_category
            product: test_product
        detection:
            sel:
                fieldA: {values}
            condition: sel
    """
    assert tenzir_backend.convert(SigmaCollection.from_yaml(rule)) == [expected]


@pytest.mark.parametrize(
    "detection,expected",
    [
        ("fieldA|re: 'Foo.*'", 'where fieldA?.match_regex("Foo.*")'),
        ("fieldA|re|i: 'Foo.*'", 'where fieldA?.match_regex("(?i)Foo.*")'),
        ("fieldA|re|i|m|s: 'Foo.*'", 'where fieldA?.match_regex("(?ims)Foo.*")'),
        ("fieldA|re: 'say \"hi\"'", 'where fieldA?.match_regex("say \\"hi\\"")'),
        ("fieldA|re: '\\\\d+'", 'where fieldA?.match_regex("\\\\\\\\d+")'),
    ],
)
def test_tenzir_regex_conversion(tenzir_backend: TenzirTQL2Backend, detection: str, expected: str):
    query = tenzir_backend.convert(SigmaCollection.from_yaml(f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    {detection}
                condition: sel
        """))[0]
    assert query.split("\n")[1] == expected


def test_tenzir_endswith_list_with_double_quote(tenzir_backend: TenzirTQL2Backend):
    query = tenzir_backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|endswith:
                        - 'say "hi"'
                        - 'other'
                condition: sel
        """))[0]
    assert (
        query.split("\n")[2]
        == 'where _sigma_lower.fieldA?.match_regex("(?i)(say\\\\ \\"hi\\"|other)$")'
    )


def test_tenzir_contains_list_with_double_quote(tenzir_backend: TenzirTQL2Backend):
    query = tenzir_backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|contains:
                        - '.dat"'
                        - '.hta"'
                condition: sel
        """))[0]
    assert query == (
        "where fieldA? != null\n"
        "_sigma_lower = {fieldA: fieldA?.to_lower()}\n"
        'where ".dat\\"" in _sigma_lower.fieldA or ".hta\\"" in _sigma_lower.fieldA\n'
        "drop _sigma_lower"
    )


@pytest.mark.parametrize(
    "values,expected",
    [
        (["'.ps1'", "'.psm1'"], r"(\\.ps1|\\.psm1)$"),
        (["'\\{AAAA}'", "'x'"], r"(\\\\\\{AAAA\\}|x)$"),
    ],
)
def test_tenzir_endswith_list_regex_escaping(
    tenzir_backend: TenzirTQL2Backend, values: list[str], expected: str
):
    items = "\n".join(f"                        - {v}" for v in values)
    query = tenzir_backend.convert(SigmaCollection.from_yaml(f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|endswith:
{items}
                condition: sel
        """))[0]
    assert query.split("\n")[2] == f'where _sigma_lower.fieldA?.match_regex("(?i){expected}")'


@pytest.mark.parametrize(
    "value,expected",
    [
        ("'val*A'", '_sigma_lower.fieldA.match_regex("(?s)^val.*a$")'),
        ("'valu?A'", '_sigma_lower.fieldA.match_regex("(?s)^valu.a$")'),
        (
            "'c:\\\\windows\\\\*\\\\cmd.exe'",
            '_sigma_lower.fieldA.match_regex("(?s)^c:\\\\\\\\windows\\\\\\\\.*\\\\\\\\cmd\\\\.exe$")',
        ),
        ("'say \"*\"'", '_sigma_lower.fieldA.match_regex("(?s)^say\\\\ \\".*\\"$")'),
        ("'star\\*'", '_sigma_lower.fieldA == "star*"'),
        ("'star\\*x*'", '_sigma_lower.fieldA.starts_with("star*x", ignore_case=true)'),
    ],
)
def test_tenzir_wildcard_values(tenzir_backend: TenzirTQL2Backend, value: str, expected: str):
    query = tenzir_backend.convert(SigmaCollection.from_yaml(f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: {value}
                condition: sel
        """))[0]
    assert query.split("\n")[2] == f"where {expected}"


def _convert_detection(backend: TenzirTQL2Backend, detection: str) -> str:
    return backend.convert(SigmaCollection.from_yaml(f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
{detection}
        """))[0]


@pytest.mark.parametrize(
    "detection,expected",
    [
        (
            "field name: value",
            'where this["field name"]? != null\nwhere this["field name"]?.to_lower() == "value"',
        ),
        (
            "field name|endswith: [a, b]",
            (
                'where this["field name"]? != null\n'
                'where this["field name"]?.to_lower().match_regex("(?i)(a|b)$")'
            ),
        ),
        ("field name|exists: true", 'where this.has("field name")'),
    ],
)
def test_tenzir_field_name_with_space(
    tenzir_backend: TenzirTQL2Backend, detection: str, expected: str
):
    query = _convert_detection(
        tenzir_backend,
        f"                sel:\n                    {detection}\n                condition: sel",
    )
    assert query == expected


def test_tenzir_keywords(tenzir_backend: TenzirTQL2Backend):
    query = _convert_detection(
        tenzir_backend,
        "                keywords:\n"
        "                    - 4624\n"
        "                    - 'C:\\\\Win \"x\"'\n"
        "                condition: keywords",
    )
    assert query == (
        'where "4624" in this.print_json() or '
        '"c:\\\\\\\\win \\\\\\"x\\\\\\"" in this.print_json().to_lower()'
    )


def test_tenzir_keywords_regex(tenzir_backend: TenzirTQL2Backend):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="Regular expression keywords"):
        _convert_detection(
            tenzir_backend,
            "                keywords:\n                    '|re': 'fo+'\n"
            "                condition: keywords",
        )


def test_tenzir_keywords_with_wildcard(tenzir_backend: TenzirTQL2Backend):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="wildcards"):
        _convert_detection(
            tenzir_backend,
            "                keywords:\n                    - 'foo*bar'\n"
            "                condition: keywords",
        )


def _convert_condition(backend: TenzirTQL2Backend, detection: str) -> str:
    """Convert a detection given as unindented YAML."""
    return _convert_detection(backend, textwrap.indent(detection, " " * 16))


@pytest.mark.parametrize(
    "detection,expected",
    [
        (
            "sel:\n    fieldA|endswith: x\ncondition: not sel",
            (
                "_sigma_lower = {fieldA: fieldA?.to_lower()}\n"
                'where not ((_sigma_lower.fieldA.ends_with("x", ignore_case=true)) else false)\n'
                "drop _sigma_lower"
            ),
        ),
        (
            "sel:\n    fieldA|gt: 5\ncondition: not sel",
            "where not ((fieldA?>5) else false)",
        ),
        (
            "sel:\n    fieldA: x\n    fieldB: y\ncondition: not sel",
            (
                "_sigma_lower = {fieldA: fieldA?.to_lower(), fieldB: fieldB?.to_lower()}\n"
                'where not ((_sigma_lower.fieldA == "x" and _sigma_lower.fieldB == "y") else false)\n'
                "drop _sigma_lower"
            ),
        ),
    ],
)
def test_tenzir_not_defaults_to_false(
    tenzir_backend: TenzirTQL2Backend, detection: str, expected: str
):
    """Negated expressions yielding null for missing fields fall back to false."""
    assert _convert_condition(tenzir_backend, detection) == expected


@pytest.mark.parametrize(
    "detection,expected_null_check",
    [
        # OR over the same field with a branch that matches missing fields: no null check
        ("sel:\n    fieldA:\n        - x\n        - null\ncondition: sel", None),
        ("sel1:\n    fieldA: x\nsel2:\n    fieldA|exists: false\ncondition: 1 of sel*", None),
        ("sel1:\n    fieldA: x\nsel2:\n    fieldA: y\ncondition: sel1 or not sel2", None),
        # OR over the same field whose branches all require the field: null check
        ("sel:\n    fieldA:\n        - x\n        - y\ncondition: sel", "where fieldA? != null"),
    ],
)
def test_tenzir_null_check_or_matching_missing_field(
    tenzir_backend: TenzirTQL2Backend, detection: str, expected_null_check: str | None
):
    first_line = _convert_condition(tenzir_backend, detection).split("\n")[0]
    if expected_null_check is None:
        assert "!= null" not in first_line
    else:
        assert first_line == expected_null_check


@pytest.mark.parametrize(
    "field,expected",
    [
        ("Image-Name", 'this["Image-Name"]?'),
        ("@timestamp", 'this["@timestamp"]?'),
        ("1field", 'this["1field"]?'),
        ("if", 'this["if"]?'),
        ("this", 'this["this"]?'),
        ("a.b-c", 'this["a"]?["b-c"]?'),
        ("a.in.c", 'this["a"]?["in"]?["c"]?'),
        ("_x.b1", "_x?.b1?"),
    ],
)
def test_tenzir_field_name_quoting(tenzir_backend: TenzirTQL2Backend, field: str, expected: str):
    query = _convert_condition(tenzir_backend, f"sel:\n    '{field}': 5\ncondition: sel")
    assert query == f"where {expected} != null\nwhere {expected} == 5"


def test_tenzir_field_name_quoting_no_to_lower_hoisting(tenzir_backend: TenzirTQL2Backend):
    """Quoted field names are not split up by the to_lower() hoisting."""
    query = _convert_condition(tenzir_backend, "sel:\n    Image-Name: x\ncondition: sel")
    assert query == (
        'where this["Image-Name"]? != null\nwhere this["Image-Name"]?.to_lower() == "x"'
    )


def test_tenzir_to_lower_hoisting_collision_free(tenzir_backend: TenzirTQL2Backend):
    """
    Lowercased values are hoisted into one record keyed by field path: string literals and
    event fields named like the aliases (fieldA_lower) are left unchanged.
    """
    rule = """
        title: Test
        status: test
        logsource:
            category: test_category
            product: test_product
        detection:
            sel:
                f: 'abc.to_lower()'
                fieldA_lower: x
                fieldA: y
                a.b: z
            condition: sel
    """
    assert tenzir_backend.convert(SigmaCollection.from_yaml(rule)) == [
        "where a?.b? != null and f? != null and fieldA? != null and fieldA_lower? != null\n"
        "_sigma_lower = {f: f?.to_lower(), fieldA_lower: fieldA_lower?.to_lower(), "
        'fieldA: fieldA?.to_lower(), "a.b": a?.b?.to_lower()}\n'
        'where _sigma_lower.f == "abc.to_lower()" and _sigma_lower.fieldA_lower == "x" '
        'and _sigma_lower.fieldA == "y" and _sigma_lower["a.b"] == "z"\n'
        "drop _sigma_lower"
    ]
