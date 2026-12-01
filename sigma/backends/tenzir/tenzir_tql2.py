# DCSO - pySigma-backend-tenzir
# Copyright (c) 2024-2026 DCSO GmbH

import ipaddress
import re
from typing import ClassVar, Dict, Tuple, Pattern, List, Optional, Union

from sigma.conversion.state import ConversionState
from sigma.conversion.deferred import DeferredQueryExpression
from sigma.rule import SigmaRule
from sigma.conversion.base import TextQueryBackend
from sigma.conditions import (
    ConditionItem,
    ConditionAND,
    ConditionOR,
    ConditionNOT,
    ConditionFieldEqualsValueExpression,
)
from sigma.types import (
    SigmaCompareExpression,
    SigmaRegularExpressionFlag,
    SigmaString,
)


class _TqlLiteral:
    """A value rendered verbatim (unquoted) in TQL, e.g. an IP address literal."""

    def __init__(self, text: str):
        self.text = text

    def __str__(self) -> str:
        return self.text


class TenzirTQL2Backend(TextQueryBackend):
    """Tenzir TQL2 backend."""

    # Operator precedence: tuple of Condition{AND,OR,NOT} in order of precedence.
    # The backend generates grouping if required
    name: ClassVar[str] = "Tenzir TQL2"
    formats: ClassVar[Dict[str, str]] = {
        "default": "Tenzir TQL2 queries",
    }
    requires_pipeline: ClassVar[bool] = (
        # TODO: does the backend requires that a processing pipeline is provided?
        # This information can be used by user interface programs like Sigma CLI
        # to warn users about inappropriate usage of the backend.
        False
    )

    precedence: ClassVar[
        Tuple[type[ConditionItem], type[ConditionItem], type[ConditionItem]]
    ] = (
        ConditionNOT,
        ConditionAND,
        ConditionOR,
    )
    group_expression: ClassVar[Optional[str]] = (
        "({expr})"  # Expression for precedence override grouping as format string with {expr} placeholder
    )

    # Generated query tokens
    token_separator: str = " "  # separator inserted between all boolean operators
    or_token: ClassVar[Optional[str]] = "or"
    and_token: ClassVar[Optional[str]] = "and"
    not_token: ClassVar[Optional[str]] = "not"
    eq_token: ClassVar[Optional[str]] = (
        " == "  # Token inserted between field and value (without separator)
    )

    # String output
    ## Fields
    ### Quoting
    # field_quote: ClassVar[str] = (
    #     "'"  # Character used to quote field characters if field_quote_pattern matches (or not, depending on field_quote_pattern_negation). No field name quoting is done if not set.
    # )
    # field_quote_pattern: ClassVar[Pattern] = re.compile(
    #     "^\\w+$"
    # )  # Quote field names if this pattern (doesn't) matches, depending on field_quote_pattern_negation. Field name is always quoted if pattern is not set.
    # field_quote_pattern_negation: ClassVar[bool] = (
    #     True  # Negate field_quote_pattern result. Field name is quoted if pattern doesn't matches if set to True (default).
    # )

    ### Escaping
    field_escape: ClassVar[Optional[str]] = (
        "\\"  # Character to escape particular parts defined in field_escape_pattern.
    )
    field_escape_quote: ClassVar[bool] = (
        True  # Escape quote string defined in field_quote
    )
    field_escape_pattern: ClassVar[Optional[Pattern]] = re.compile(
        "\\s"
    )  # All matches of this pattern are prepended with the string contained in field_escape.

    ## Values
    str_quote: ClassVar[str] = (
        '"'  # string quoting character (added as escaping character)
    )
    escape_char: ClassVar[Optional[str]] = (
        "\\"  # Escaping character for special characters inside string
    )
    wildcard_multi: ClassVar[Optional[str]] = (
        "*"  # Character used as multi-character wildcard
    )
    wildcard_single: ClassVar[Optional[str]] = (
        "*"  # Character used as single-character wildcard
    )
    add_escaped: ClassVar[str] = (
        "\\"  # Characters quoted in addition to wildcards and string quote
    )
    filter_chars: ClassVar[str] = ""  # Characters filtered
    bool_values: ClassVar[Dict[bool, Union[str, None]]] = (
        {  # Values to which boolean values are mapped.
            True: "true",
            False: "false",
        }
    )

    # String matching operators. if none is appropriate eq_token is used.
    startswith_expression: ClassVar[Optional[str]] = "{field}.starts_with({value}, ignore_case=true)"
    endswith_expression: ClassVar[Optional[str]] = "{field}.ends_with({value}, ignore_case=true)"
    contains_expression: ClassVar[Optional[str]] = "{value} in {field}"
    wildcard_match_expression: ClassVar[Optional[str]] = (
        "{field}.match_regex({value})"  # Special expression if wildcards can't be matched with the eq_token operator
    )

    # Regular expressions
    # Regular expression query as format string with placeholders {field}, {regex}, {flag_x} where x
    # is one of the flags shortcuts supported by Sigma (currently i, m and s) and refers to the
    # token stored in the class variable re_flags.
    re_expression: ClassVar[Optional[str]] = '{field}.match_regex("(?i:{regex})")'
    re_escape_char: ClassVar[Optional[str]] = (
        "\\"  # Character used for escaping in regular expressions
    )
    re_escape: ClassVar[Tuple[str]] = ()  # List of strings that are escaped
    re_escape_escape_char: bool = True  # If True, the escape character is also escaped
    re_flag_prefix: bool = (
        True  # If True, the flags are prepended as (?x) group at the beginning of the regular expression, e.g. (?i). If this is not supported by the target, it should be set to False.
    )
    # Mapping from SigmaRegularExpressionFlag values to static string templates that are used in
    # flag_x placeholders in re_expression template.
    # By default, i, m and s are defined. If a flag is not supported by the target query language,
    # remove it from re_flags or don't define it to ensure proper error handling in case of appearance.
    re_flags: Dict[SigmaRegularExpressionFlag, str] = {
        SigmaRegularExpressionFlag.IGNORECASE: "i",
        SigmaRegularExpressionFlag.MULTILINE: "m",
        SigmaRegularExpressionFlag.DOTALL: "s",
    }

    # Case sensitive string matching expression. String is quoted/escaped like a normal string.
    # Placeholders {field} and {value} are replaced with field name and quoted/escaped string.
    case_sensitive_match_expression: ClassVar[Optional[str]] = "{field} == {value}"
    # Case sensitive string matching operators similar to standard string matching. If not provided,
    # case_sensitive_match_expression is used.
    case_sensitive_startswith_expression: ClassVar[Optional[str]] = "{field}.starts_with({value})"
    case_sensitive_endswith_expression: ClassVar[Optional[str]] = "{field}.ends_with({value})"
    case_sensitive_contains_expression: ClassVar[Optional[str]] = "{field}.contains({value})"

    # CIDR expressions: define CIDR matching if backend has native support. Else pySigma expands
    # CIDR values into string wildcard matches.
    cidr_expression: ClassVar[Optional[str]] = (
        "{field} in {value}"  # CIDR expression query as format string with placeholders {field}, {value} (the whole CIDR value), {network} (network part only), {prefixlen} (length of network mask prefix) and {netmask} (CIDR network mask only).
    )

    # Numeric comparison operators
    compare_op_expression: ClassVar[Optional[str]] = (
        "{field}{operator}{value}"  # Compare operation query as format string with placeholders {field}, {operator} and {value}
    )
    # Mapping between CompareOperators elements and strings used as replacement for {operator} in compare_op_expression
    compare_operators: ClassVar[
        Optional[Dict[SigmaCompareExpression.CompareOperators, str]]
    ] = {
        SigmaCompareExpression.CompareOperators.LT: "<",
        SigmaCompareExpression.CompareOperators.LTE: "<=",
        SigmaCompareExpression.CompareOperators.GT: ">",
        SigmaCompareExpression.CompareOperators.GTE: ">=",
    }

    # Expression for comparing two event fields
    field_equals_field_expression: ClassVar[Optional[str]] = (
        "{field1} == {field2}"  # Field comparison expression with the placeholders {field1} and {field2} corresponding to left field and right value side of Sigma detection item
    )
    field_equals_field_escaping_quoting: Tuple[bool, bool] = (
        False,
        False,
    )  # If regular field-escaping/quoting is applied to field1 and field2. A custom escaping/quoting can be implemented in the convert_condition_field_eq_field_escape_and_quote method.

    # Null/None expressions
    field_null_expression: ClassVar[Optional[str]] = (
        "{field} == null"  # Expression for field has null value as format string with {field} placeholder for field name
    )

    # Field existence condition expressions.
    field_exists_expression: ClassVar[Optional[str]] = (
        'this.has("{field}")'  # Expression for field existence as format string with {field} placeholder for field name
    )
    field_not_exists_expression: ClassVar[Optional[str]] = (
        'not this.has("{field}")'  # Expression for field non-existence as format string with {field} placeholder for field name. If not set, field_exists_expression is negated with boolean NOT.
    )

    # Field value in list, e.g. "field in (value list)" or "field containsall (value list)"
    convert_or_as_in: ClassVar[bool] = True  # Convert OR as in-expression
    convert_and_as_in: ClassVar[bool] = True  # Convert AND as in-expression
    in_expressions_allow_wildcards: ClassVar[bool] = (
        False  # Values in list can contain wildcards. If set to False (default) only plain values are converted into in-expressions.
    )
    field_in_list_expression: ClassVar[Optional[str]] = (
        "{field} {op} [{list}]"  # Expression for field in list of values as format string with placeholders {field}, {op} and {list}
    )
    or_in_operator: ClassVar[Optional[str]] = (
        "in"  # Operator used to convert OR into in-expressions. Must be set if convert_or_as_in is set
    )
    and_in_operator: ClassVar[Optional[str]] = (
        "contains-all"  # Operator used to convert AND into in-expressions. Must be set if convert_and_as_in is set
    )
    list_separator: ClassVar[Optional[str]] = ", "  # List element separator

    # Value not bound to a field
    unbound_value_str_expression: ClassVar[Optional[str]] = (
        '"{value}"'  # Expression for string value not bound to a field as format string with placeholder {value}
    )
    unbound_value_num_expression: ClassVar[Optional[str]] = (
        "{value}"  # Expression for number value not bound to a field as format string with placeholder {value}
    )
    unbound_value_re_expression: ClassVar[Optional[str]] = (
        "_=~{value}"  # Expression for regular expression not bound to a field as format string with placeholder {value} and {flag_x} as described for re_expression
    )

    # Correlations
    correlation_methods: ClassVar[Optional[Dict[str, str]]] = {
        "stats": "Correlation with 'every' command",
    }
    default_correlation_method: ClassVar[str] = "stats"
    default_correlation_query: ClassVar[Optional[Dict[str, str]]] = {
        "stats": "{search}\n{aggregate}\n{condition}"
    }
    temporal_correlation_query: ClassVar[Optional[Dict[str, str]]] = {
        "stats": "{search}\n{typing}\n{aggregate}\n{condition}"
    }

    correlation_search_single_rule_expression: ClassVar[Optional[str]] = "{query}"
    correlation_search_multi_rule_expression: ClassVar[Optional[str]] = "{queries}"
    correlation_search_multi_rule_query_expression: ClassVar[Optional[str]] = (
        "({query})"
    )
    correlation_search_multi_rule_query_expression_joiner: ClassVar[Optional[str]] = (
        " or "
    )

    typing_expression: ClassVar[Optional[str]] = "| eval event_type=case({queries})"
    typing_rule_query_expression: ClassVar[Optional[str]] = '{query}, "{ruleid}"'
    typing_rule_query_expression_joiner: ClassVar[Optional[str]] = ", "

    # not yet supported for tenzir because all queries from correlated rules are combined into one query.
    # correlation_search_field_normalization_expression: ClassVar[str] = " | rename {field} as {alias}"
    # correlation_search_field_normalization_expression_joiner: ClassVar[str] = ""

    event_count_aggregation_expression: ClassVar[Optional[Dict[str, str]]] = {
        "stats": """
every {timespan} {{
  ts = round(time, {timespan})
  summarize ts, event_count=count_distinct({field}), {groupby}
}}
"""
    }
    value_count_aggregation_expression: ClassVar[Optional[Dict[str, str]]] = {
        "stats": """
every {timespan} {{
  ts = round(time, {timespan})
  summarize ts, aggr_field=distinct({field}){groupby}
}}
"""
    }
    temporal_aggregation_expression: ClassVar[Optional[Dict[str, str]]] = {
        "stats": "| eval timebucket=date_trunc({timespan}, @timestamp) | stats event_type_count=count_distinct(event_type){groupby}"
    }

    timespan_mapping: ClassVar[Optional[Dict[str, str]]] = {
        "s": "s",
        "m": "min",
        "h": "h",
        "d": "d",
        "w": "w",
        "M": "mo",
        "y": "y",
    }

    referenced_rules_expression: ClassVar[Optional[Dict[str, str]]] = {
        "stats": "{ruleid}"
    }
    referenced_rules_expression_joiner: ClassVar[Optional[Dict[str, str]]] = {
        "stats": ","
    }

    groupby_expression_nofield: ClassVar = {"stats": " "}
    groupby_expression: ClassVar[Optional[Dict[str, str]]] = {"stats": "{fields}"}
    groupby_field_expression: ClassVar[Optional[Dict[str, str]]] = {"stats": "{field}"}
    groupby_field_expression_joiner: ClassVar[Optional[Dict[str, str]]] = {
        "stats": ", "
    }

    event_count_condition_expression: ClassVar[Optional[Dict[str, str]]] = {
        "stats": "where event_count {op} {count}"
    }
    value_count_condition_expression: ClassVar[Optional[Dict[str, str]]] = {
        "stats": "where length(aggr_field) {op} {count}"
    }
    temporal_condition_expression: ClassVar[Optional[Dict[str, str]]] = {
        "stats": "where event_type_count {op} {count}"
    }

    # Query finalization: appending and concatenating deferred query part
    deferred_start: ClassVar[Optional[str]] = (
        "\n| "  # String used as separator between main query and deferred parts
    )
    deferred_separator: ClassVar[Optional[str]] = (
        "\n| "  # String used to join multiple deferred query parts
    )
    deferred_only_query: ClassVar[str] = (
        "*"  # String used as query if final query only contains deferred expression
    )

    # Enable field existence checks for all field-to-value conversions
    # add_field_null_check: ClassVar[bool] = False
    add_field_null_check: ClassVar[bool] = True

    def _track_field_for_null_check(self, field: str, state: ConversionState) -> None:
        """
        Tracks a field name for null checks to be applied in finalize_query_default().
        This ensures each field is checked for null only once, even if it appears multiple times.

        Example:
            Input fields: EventID, EventID, ProcessName
            Deduplicated: EventID, ProcessName
            Output: where EventID != null
                   where ProcessName != null
                   where <main_query>
        """
        if not self.add_field_null_check or isinstance(state, DeferredQueryExpression):
            return

        # Initialize field tracking set in state if not present
        if not hasattr(state, "tenzir_null_checked_fields"):
            state.tenzir_null_checked_fields = set()

        if "to_lower()" in field:
            # Extract original field name without .to_lower() for tracking
            original_field = field.replace(".to_lower()", "")
            field = original_field

        # Add field to set (automatically deduplicates)
        state.tenzir_null_checked_fields.add(field)

    def _is_endswith_expression(self, arg: ConditionFieldEqualsValueExpression) -> bool:
        """Check if an argument is an endswith expression (value starts with wildcard)."""
        if not isinstance(arg.value, SigmaString):
            return False
        from sigma.types import SpecialChars

        return (
            arg.value.startswith(SpecialChars.WILDCARD_MULTI)
            and not arg.value[1:].contains_special()
        )

    def _optimize_endswith_list(
        self,
        cond: ConditionOR,
        state: ConversionState,
    ) -> Union[str, DeferredQueryExpression, None]:
        """
        Optimize multiple endswith expressions for the same field into a single regex.
        Returns None if optimization cannot be applied.
        """
        # Check all args are endswith expressions for the same field
        if not all(
            isinstance(arg, ConditionFieldEqualsValueExpression) for arg in cond.args
        ):
            return None

        # Get the field from the first arg
        field = cond.args[0].field

        # Check all args reference the same field and are endswith expressions
        for arg in cond.args:
            if arg.field != field or not self._is_endswith_expression(arg):
                return None

        # All checks passed - we can optimize into a regex
        # Extract suffixes (removing leading wildcard)
        def re2_escape(s: str) -> str:
            result = []
            for ch in s:
                if ch == "\\":
                    result.append("\\\\\\\\")
                elif ch in r"^$*+?()[]{}|":
                    result.append("\\" + ch)
                else:
                    result.append(ch)
            return "".join(result)

        suffixes = []
        for arg in cond.args:
            suffix = arg.value[1:]
            suffix_str = str(suffix)
            escaped = re2_escape(suffix_str)
            suffixes.append(escaped)

        # Build regex pattern: matches any of the suffixes at end
        pattern = f"({'|'.join(suffixes)})$"

        # Track field for null checks
        self._track_field_for_null_check(field, state)

        # Apply to_lower to field if not already present
        if ".to_lower()" not in field:
            field = f"{field}.to_lower()"

        # Return match_regex expression
        return f'{field}?.match_regex("(?i){pattern}")'

    def convert_condition_or(
        self, cond: ConditionOR, state: ConversionState
    ) -> Union[str, DeferredQueryExpression, None]:
        """
        Override to optimize endswith list into regex.
        Falls back to default behavior if optimization doesn't apply.
        """
        # Try to optimize endswith list into regex
        optimized = self._optimize_endswith_list(cond, state)
        if optimized is not None:
            return optimized

        # Fall back to default OR conversion
        return super().convert_condition_or(cond, state)

    @staticmethod
    def _ip_literal(value) -> Optional[_TqlLiteral]:
        """Return a TQL IP literal if the value is a plain IPv4/IPv6 address string.

        Tenzir parses ``192.168.1.1`` as an ip, so it is emitted unquoted and is never
        lowercased. Only pure string parsing (stdlib ``ipaddress``) is used here; no
        network access, sockets or DNS lookups are ever performed. Strings that merely
        look like addresses (e.g. versions such as ``2.4.31.566``) are rejected.
        """
        if not (
            isinstance(value, SigmaString)
            and len(value.s) == 1
            and isinstance(value.s[0], str)
        ):
            return None
        text = value.s[0]
        if "%" in text:  # IPv6 scope ids are not valid TQL ip literals
            return None
        try:
            return _TqlLiteral(str(ipaddress.ip_address(text)))
        except ValueError:
            return None

    def convert_condition_as_in_expression(
        self, cond: Union[ConditionOR, ConditionAND], state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        """
        Convert a value list into an in-expression.

        Tenzir's to_lower() only accepts strings and yields null for numbers, IPs and
        lists, so it is applied only to string values. Types follow the Sigma rule:
        numbers and IP addresses are compared as-is, strings are lowercased.
        Mixed lists are split into one expression per type.
        """
        args = list(cond.args)
        numeric_args = []  # numbers and IPs: compared as-is, never lowercased
        string_args = []
        for arg in args:
            if isinstance(arg, ConditionFieldEqualsValueExpression):
                ip = self._ip_literal(arg.value)
                if ip is not None:
                    arg.value = ip
                    numeric_args.append(arg)
                    continue
                if not isinstance(arg.value, SigmaString):
                    numeric_args.append(arg)  # numbers etc.: never lowercase
                    continue
            string_args.append(arg)

        if numeric_args and string_args:
            parts = []
            for group in (numeric_args, string_args):
                if len(group) == 1 and group is numeric_args:
                    self._track_field_for_null_check(group[0].field, state)
                    parts.append(
                        f"{self.escape_and_quote_field(group[0].field)}{self.eq_token}{group[0].value}"
                    )
                elif len(group) == 1:
                    parts.append(self.convert_condition_field_eq_val(group[0], state))
                else:
                    parts.append(
                        self.convert_condition_as_in_expression(
                            type(cond)(group, cond.source), state
                        )
                    )
            joiner = " or " if isinstance(cond, ConditionOR) else " and "
            return self.group_expression.format(expr=joiner.join(parts))

        for arg in numeric_args:
            self._track_field_for_null_check(arg.field, state)

        for arg in string_args:
            if isinstance(arg, ConditionFieldEqualsValueExpression):
                # Track field for null checks
                self._track_field_for_null_check(arg.field, state)

                if ".to_lower()" not in arg.field:
                    arg.field = f"{arg.field}.to_lower()"
                # Only apply lower() if value is a string type
                if hasattr(arg.value, "lower"):
                    arg.value = arg.value.lower()

        return super().convert_condition_as_in_expression(cond, state)

    def convert_condition_field_eq_val_str(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        """Conversion of field = string value expressions"""
        # Store the original field for null check tracking
        original_field = cond.field

        ip = self._ip_literal(cond.value)
        if ip is not None:
            self._track_field_for_null_check(original_field, state)
            return f"{self.escape_and_quote_field(cond.field)}{self.eq_token}{ip}"

        if ".to_lower()" in cond.field:
            if hasattr(cond.value, "s"):
                if isinstance(cond.value.s, tuple):
                    cond.value.s = tuple(
                        item.lower() if isinstance(item, str) else item
                        for item in cond.value.s
                    )
                elif isinstance(cond.value.s, list):
                    cond.value.s = list(
                        item.lower() if isinstance(item, str) else item
                        for item in cond.value.s
                    )
                else:
                    cond.value.s = cond.value.s.lower()
            value = super().convert_condition_field_eq_val_str(cond, state)
            if self.wildcard_match_expression is not None and "match_regex" in value:
                value = value.replace(self.wildcard_multi, ".*")
            self._track_field_for_null_check(original_field, state)
            return value
        else:
            cond.field = f"{cond.field}.to_lower()"
            if hasattr(cond.value, "s"):
                if isinstance(cond.value.s, tuple):
                    cond.value.s = tuple(
                        item.lower() if isinstance(item, str) else item
                        for item in cond.value.s
                    )
                elif isinstance(cond.value.s, list):
                    cond.value.s = list(
                        item.lower() if isinstance(item, str) else item
                        for item in cond.value.s
                    )
                else:
                    cond.value.s = cond.value.s.lower()
            value = super().convert_condition_field_eq_val_str(cond, state)
            if self.wildcard_match_expression is not None and "match_regex" in value:
                value = value.replace(self.wildcard_multi, ".*")
            self._track_field_for_null_check(original_field, state)
            return value

    # TQL2 keywords and method names that must never receive optional-chaining '?'
    _TQLKW: ClassVar[frozenset] = frozenset(
        {
            "where",
            "and",
            "or",
            "not",
            "null",
            "true",
            "false",
            "in",
            "every",
            "summarize",
            "eval",
            "case",
            "event_type",
            "event_count",
            "aggr_field",
            "ts",
            "to_lower",
            "ends_with",
            "starts_with",
            "match_regex",
            "has",
            "contains",
            "count_distinct",
            "distinct",
            "round",
            "time",
            "date_trunc",
            "length",
        }
    )

    @classmethod
    def _add_optional_chaining(cls, query: str) -> str:
        """
        Transforms field path dotted notation to optional-chaining TQL2 syntax by
        inserting '?' after each field segment in a dotted path.

        Rules:
        - A dot preceded by a word character (field segment) becomes '?.' so that
          'a.b.c' → 'a?.b?.c?'.
        - Dots preceded by ')' (end of method call) are left unchanged so that
          'to_lower().ends_with(...)' stays as-is.
        - A trailing '?' is appended to the last field segment of a path when it
          is not immediately followed by '(' (i.e. it is a plain field reference,
          not a method call).
        - TQL2 keywords and built-in method names are never modified.
        - Substitutions are only performed outside of double-quoted string literals
          to avoid corrupting values.
        """

        def transform_segment(text: str) -> str:
            # Step 1: replace field-to-field dots: word.word → word?.word
            # Only when the left-hand token is not a TQL2 keyword/method.
            def dot_repl(m: re.Match) -> str:
                token = m.group(1)
                if token in cls._TQLKW or re.fullmatch(r"\d+", token):
                    return f"{token}."
                return f"{token}?."

            result = re.sub(r"(\w+)\.(?=\w)", dot_repl, text)

            # Step 2: add trailing '?' to a word token that is a field reference –
            # i.e. the last segment of a dotted path.  We recognise field references
            # as tokens that were the target of a '?.' substitution in step 1 (so
            # they are now preceded by '?.') OR tokens that stand alone as field
            # names (preceded by 'where ', ' and ', ' or ', 'not ', '(').
            # A token is NOT a field reference if it is a keyword, a number, or is
            # immediately followed by '(' (method call).
            def trail_repl(m: re.Match) -> str:
                token = m.group(1)
                if token in cls._TQLKW:
                    return token
                if re.fullmatch(r"\d+", token):
                    return token
                return f"{token}?"

            # Match word tokens (including hyphenated names) NOT already ending in
            # '?' and NOT followed by '(' – preceded by '?.' means last field segment
            result = re.sub(r"(?<=[?.])(\w[\w-]*)(?![\w.(|?-])", trail_repl, result)

            # Also handle the very first (or only) segment of a dotted path that
            # was turned into 'token?.' – its trailing '?' was already added in
            # step 1.  We still need to handle standalone field names that have NO
            # dot at all (e.g. 'fieldA' in 'where fieldA != null').
            # These appear after: 'where ', 'and ', 'or ', 'not ', '('
            result = re.sub(
                r"(?:(?<=where )|(?<=and )|(?<=or )|(?<=not )|(?<=\())"
                r"(\w[\w-]*)(?![\w.(|?-])",
                trail_repl,
                result,
            )
            return result

        # Split the query on double-quoted string literals, transform only the
        # non-quoted parts, then reassemble.
        parts = re.split(r'("[^"]*")', query)
        transformed = []
        for i, part in enumerate(parts):
            if i % 2 == 1:
                # Odd indices are quoted string literals – leave unchanged
                transformed.append(part)
            else:
                transformed.append(transform_segment(part))
        return "".join(transformed)

    @classmethod
    def _add_optional_chaining_to_field(cls, field: str) -> str:
        """
        Add optional-chaining '?' suffix to field path segments.
        Transforms dotted field paths to use '?.' between segments and trailing '?'.

        Examples:
            'process.cmd_line' → 'process?.cmd_line?'
            'process.file.path' → 'process?.file?.path?'
            'type_uid' → 'type_uid?'
        """
        parts = field.split(".")
        if len(parts) == 1:
            return f"{parts[0]}?"

        return "".join(f"{part}?." for part in parts[:-1]) + f"{parts[-1]}?"

    @staticmethod
    def _make_to_lower_alias(field_expr: str) -> str:
        """
        Derive a flat alias name from an optional-chaining field expression ending in
        '.to_lower()'.  E.g.:
            'fieldA?.to_lower()'                       -> 'fieldA_lower'
            'http_request?.url?.hostname?.to_lower()'  -> 'http_request.url.hostname_lower'
        """
        # Strip the trailing .to_lower() (and optional preceding '?')
        path = re.sub(r"[?]?\.to_lower\(\)$", "", field_expr)
        # Normalise optional-chaining dots to plain dots
        path = path.replace("?.", ".")
        # Strip any remaining trailing '?' (bare field reference)
        path = path.rstrip("?")
        # Append _lower to the last segment
        if "." in path:
            prefix, _, last = path.rpartition(".")
            return f"{prefix}.{last}_lower"
        return f"{path}_lower"

    def finalize_query_default(
        self, rule: SigmaRule, query: str, index: int, state: ConversionState
    ) -> str:
        # Build the query parts
        null_check_lines = []

        # If field null checks are enabled, build null check lines
        if self.add_field_null_check and hasattr(state, "tenzir_null_checked_fields"):
            null_checks = [
                f"{self._add_optional_chaining_to_field(field)} != null" for field in sorted(state.tenzir_null_checked_fields)
            ]
            if null_checks:
                null_check_condition = " and ".join(null_checks)
                null_check_lines = [f"where {null_check_condition}"]

        # Build the main query with optional chaining
        main_query = self._add_optional_chaining(f"where {query}")

        # Hoist every X?.to_lower() call into a named alias for performance.
        # Pattern matches an optional-chaining field path ending in .to_lower().
        to_lower_pattern = re.compile(r"[\w]+(?:[?]\.\w+)*[?]?\.to_lower\(\)")
        seen: dict[str, str] = {}  # field_expr -> alias (ordered by first appearance)
        for m in to_lower_pattern.finditer(main_query):
            expr = m.group(0)
            if expr not in seen:
                seen[expr] = self._make_to_lower_alias(expr)

        # Build preamble assignment lines (lhs uses plain dotted path, rhs the original expr)
        assignment_lines = []
        if seen:
            assignment_lines = [f"{alias} = {expr}" for expr, alias in seen.items()]

        # Replace every occurrence of each to_lower() expression in the query.
        # Longer expressions first to avoid partial replacements.
        rewritten = main_query
        for expr in sorted(seen, key=len, reverse=True):
            alias = seen[expr]
            rewritten = rewritten.replace(expr, alias)

        # Build drop line
        drop_line = ""
        if seen:
            drop_fields = ", ".join(seen.values())
            drop_line = f"drop {drop_fields}"

        # Assemble final query: assignments → null_checks → query → drop
        result_lines = assignment_lines + null_check_lines + [rewritten]
        if drop_line:
            result_lines.append(drop_line)

        return "\n".join(result_lines)

    def convert_condition_field_eq_val_num(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        """Conversion of field = number value expressions with field null check tracking"""
        original_field = cond.field
        value = super().convert_condition_field_eq_val_num(cond, state)
        self._track_field_for_null_check(original_field, state)
        return value

    def convert_condition_field_eq_val_bool(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        """Conversion of field = bool value expressions with field null check tracking"""
        original_field = cond.field
        value = super().convert_condition_field_eq_val_bool(cond, state)
        self._track_field_for_null_check(original_field, state)
        return value

    def convert_condition_field_eq_val_re(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        """Conversion of field matches regex expressions with field null check tracking"""
        original_field = cond.field
        value = super().convert_condition_field_eq_val_re(cond, state)
        self._track_field_for_null_check(original_field, state)
        return value

    def convert_condition_field_eq_val_cidr(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        """Conversion of field CIDR match expressions with field null check tracking"""
        original_field = cond.field
        value = super().convert_condition_field_eq_val_cidr(cond, state)
        self._track_field_for_null_check(original_field, state)
        return value

    def convert_condition_field_compare_op_val(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        """Conversion of field compare operator expressions with field null check tracking"""
        original_field = cond.field
        value = super().convert_condition_field_compare_op_val(cond, state)
        self._track_field_for_null_check(original_field, state)
        return value

    def finalize_output_default(self, queries: List[Dict]) -> Dict:
        return list(queries)
