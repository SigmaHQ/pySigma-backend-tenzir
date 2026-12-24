# DCSO - pySigma-backend-tenzir
# Copyright (c) 2024-2026 DCSO GmbH

import ipaddress
import json
import re
from re import Pattern
from typing import Any, ClassVar, cast

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionItem,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.conversion.base import TextQueryBackend
from sigma.conversion.deferred import DeferredQueryExpression
from sigma.conversion.state import ConversionState
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaValueError
from sigma.rule import SigmaRule
from sigma.types import (
    CompareOperators,
    SigmaExists,
    SigmaNull,
    SigmaRegularExpression,
    SigmaRegularExpressionFlag,
    SigmaString,
    SpecialChars,
)


class TenzirTQL2Backend(TextQueryBackend):
    """Tenzir TQL2 backend."""

    # Operator precedence: tuple of Condition{AND,OR,NOT} in order of precedence.
    # The backend generates grouping if required
    name: ClassVar[str] = "Tenzir TQL2"
    formats: ClassVar[dict[str, str]] = {
        "default": "Tenzir TQL2 queries",
    }
    requires_pipeline: ClassVar[bool] = (
        # TODO: does the backend requires that a processing pipeline is provided?
        # This information can be used by user interface programs like Sigma CLI
        # to warn users about inappropriate usage of the backend.
        False
    )

    precedence: ClassVar[tuple[type[ConditionItem], type[ConditionItem], type[ConditionItem]]] = (
        ConditionNOT,
        ConditionAND,
        ConditionOR,
    )
    group_expression: ClassVar[str | None] = (
        "({expr})"  # Expression for precedence override grouping as format string with {expr} placeholder
    )

    # Generated query tokens
    token_separator: str = " "  # separator inserted between all boolean operators
    or_token: ClassVar[str] = "or"
    and_token: ClassVar[str] = "and"
    not_token: ClassVar[str] = "not"
    eq_token: ClassVar[str] = " == "  # Token inserted between field and value (without separator)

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
    field_escape: ClassVar[str | None] = (
        "\\"  # Character to escape particular parts defined in field_escape_pattern.
    )
    field_escape_quote: ClassVar[bool] = True  # Escape quote string defined in field_quote
    field_escape_pattern: ClassVar[Pattern | None] = re.compile(
        "\\s"
    )  # All matches of this pattern are prepended with the string contained in field_escape.

    ## Values
    str_quote: ClassVar[str] = '"'  # string quoting character (added as escaping character)
    escape_char: ClassVar[str | None] = (
        "\\"  # Escaping character for special characters inside string
    )
    wildcard_multi: ClassVar[str | None] = "*"  # Character used as multi-character wildcard
    wildcard_single: ClassVar[str | None] = "*"  # Character used as single-character wildcard
    add_escaped: ClassVar[str] = "\\"  # Characters quoted in addition to wildcards and string quote
    filter_chars: ClassVar[str] = ""  # Characters filtered
    bool_values: ClassVar[dict[bool, str | None]] = {  # Values to which boolean values are mapped.
        True: "true",
        False: "false",
    }

    # String matching operators. if none is appropriate eq_token is used.
    startswith_expression: ClassVar[str | None] = "{field}.starts_with({value}, ignore_case=true)"
    endswith_expression: ClassVar[str | None] = "{field}.ends_with({value}, ignore_case=true)"
    contains_expression: ClassVar[str | None] = "{value} in {field}"
    # Values with wildcards that can't be matched with the expressions above are converted into an
    # anchored regular expression. {regex} is the regular expression as content of a TQL string.
    wildcard_match_expression: ClassVar[str | None] = '{field}.match_regex("(?s)^{regex}$")'

    # Regular expressions
    # Regular expression query as format string with placeholders {field}, {regex}, {flag_x} where x
    # is one of the flags shortcuts supported by Sigma (currently i, m and s) and refers to the
    # token stored in the class variable re_flags.
    # Sigma regular expressions are case-sensitive unless the i flag is set (re_flag_prefix).
    re_expression: ClassVar[str | None] = '{field}.match_regex("{regex}")'
    re_escape_char: ClassVar[str] = "\\"  # Character used for escaping in regular expressions
    # Double quotes are escaped for the TQL string, the escape character itself is escaped below.
    re_escape: ClassVar[list[str]] = ['"']
    re_escape_escape_char: bool = True  # If True, the escape character is also escaped
    re_flag_prefix: bool = (
        True  # If True, the flags are prepended as (?x) group at the beginning of the regular expression, e.g. (?i). If this is not supported by the target, it should be set to False.
    )
    # Mapping from SigmaRegularExpressionFlag values to static string templates that are used in
    # flag_x placeholders in re_expression template.
    # By default, i, m and s are defined. If a flag is not supported by the target query language,
    # remove it from re_flags or don't define it to ensure proper error handling in case of appearance.
    re_flags: dict[SigmaRegularExpressionFlag, str] = (
        {  # noqa: RUF012 (not a ClassVar in the base class)
            SigmaRegularExpressionFlag.IGNORECASE: "i",
            SigmaRegularExpressionFlag.MULTILINE: "m",
            SigmaRegularExpressionFlag.DOTALL: "s",
        }
    )

    # Case sensitive string matching expression. String is quoted/escaped like a normal string.
    # Placeholders {field} and {value} are replaced with field name and quoted/escaped string.
    case_sensitive_match_expression: ClassVar[str | None] = "{field} == {value}"
    # Case sensitive string matching operators similar to standard string matching. If not provided,
    # case_sensitive_match_expression is used.
    case_sensitive_startswith_expression: ClassVar[str | None] = "{field}.starts_with({value})"
    case_sensitive_endswith_expression: ClassVar[str | None] = "{field}.ends_with({value})"
    case_sensitive_contains_expression: ClassVar[str | None] = "{field}.contains({value})"
    case_sensitive_wildcard_match_expression: ClassVar[str] = '{field}.match_regex("(?s)^{regex}$")'

    # CIDR expressions: define CIDR matching if backend has native support. Else pySigma expands
    # CIDR values into string wildcard matches.
    cidr_expression: ClassVar[str | None] = (
        "{field} in {value}"  # CIDR expression query as format string with placeholders {field}, {value} (the whole CIDR value), {network} (network part only), {prefixlen} (length of network mask prefix) and {netmask} (CIDR network mask only).
    )

    # Numeric comparison operators
    compare_op_expression: ClassVar[str | None] = (
        "{field}{operator}{value}"  # Compare operation query as format string with placeholders {field}, {operator} and {value}
    )
    # Mapping between CompareOperators elements and strings used as replacement for {operator} in compare_op_expression
    compare_operators: ClassVar[dict[CompareOperators, str] | None] = {
        CompareOperators.LT: "<",
        CompareOperators.LTE: "<=",
        CompareOperators.GT: ">",
        CompareOperators.GTE: ">=",
    }

    # Expression for comparing two event fields
    field_equals_field_expression: ClassVar[str | None] = (
        "{field1} == {field2}"  # Field comparison expression with the placeholders {field1} and {field2} corresponding to left field and right value side of Sigma detection item
    )
    field_equals_field_escaping_quoting: tuple[bool, bool] = (
        False,
        False,
    )  # If regular field-escaping/quoting is applied to field1 and field2. A custom escaping/quoting can be implemented in the convert_condition_field_eq_field_escape_and_quote method.

    # Null/None expressions
    field_null_expression: ClassVar[str | None] = (
        "{field} == null"  # Expression for field has null value as format string with {field} placeholder for field name
    )

    # Field existence condition expressions.
    field_exists_expression: ClassVar[str | None] = (
        'this.has("{field}")'  # Expression for field existence as format string with {field} placeholder for field name
    )
    field_not_exists_expression: ClassVar[str | None] = (
        'not this.has("{field}")'  # Expression for field non-existence as format string with {field} placeholder for field name. If not set, field_exists_expression is negated with boolean NOT.
    )

    # Field value in list, e.g. "field in (value list)" or "field containsall (value list)"
    convert_or_as_in: ClassVar[bool] = True  # Convert OR as in-expression
    convert_and_as_in: ClassVar[bool] = True  # Convert AND as in-expression
    in_expressions_allow_wildcards: ClassVar[bool] = (
        False  # Values in list can contain wildcards. If set to False (default) only plain values are converted into in-expressions.
    )
    field_in_list_expression: ClassVar[str | None] = (
        "{field} {op} [{list}]"  # Expression for field in list of values as format string with placeholders {field}, {op} and {list}
    )
    or_in_operator: ClassVar[str | None] = (
        "in"  # Operator used to convert OR into in-expressions. Must be set if convert_or_as_in is set
    )
    and_in_operator: ClassVar[str | None] = (
        "contains-all"  # Operator used to convert AND into in-expressions. Must be set if convert_and_as_in is set
    )
    list_separator: ClassVar[str | None] = ", "  # List element separator

    # Value not bound to a field (keywords): searched in the JSON representation of the event.
    # {value} is the JSON-escaped value as content of a TQL string.
    unbound_value_str_expression: ClassVar[str | None] = (
        '"{value}" in this.print_json().to_lower()'  # Expression for string value not bound to a field as format string with placeholder {value}
    )
    unbound_value_num_expression: ClassVar[str | None] = (
        '"{value}" in this.print_json()'  # Expression for number value not bound to a field as format string with placeholder {value}
    )
    # Regular expressions not bound to a field are not supported (see convert_condition_val_re).
    unbound_value_re_expression: ClassVar[str | None] = None

    # Correlations
    correlation_methods: ClassVar[dict[str, str] | None] = {
        "stats": "Correlation with 'every' command",
    }
    default_correlation_method: ClassVar[str] = "stats"
    default_correlation_query: ClassVar[dict[str, str] | None] = {
        "stats": "{search}\n{aggregate}\n{condition}"
    }
    temporal_correlation_query: ClassVar[dict[str, str] | None] = {
        "stats": "{search}\n{typing}\n{aggregate}\n{condition}"
    }

    correlation_search_single_rule_expression: ClassVar[str | None] = "{query}"
    correlation_search_multi_rule_expression: ClassVar[str | None] = "{queries}"
    correlation_search_multi_rule_query_expression: ClassVar[str | None] = "({query})"
    correlation_search_multi_rule_query_expression_joiner: ClassVar[str | None] = " or "

    typing_expression: ClassVar[str | None] = "| eval event_type=case({queries})"
    typing_rule_query_expression: ClassVar[str | None] = '{query}, "{ruleid}"'
    typing_rule_query_expression_joiner: ClassVar[str | None] = ", "

    # not yet supported for tenzir because all queries from correlated rules are combined into one query.
    # correlation_search_field_normalization_expression: ClassVar[str] = " | rename {field} as {alias}"
    # correlation_search_field_normalization_expression_joiner: ClassVar[str] = ""

    event_count_aggregation_expression: ClassVar[dict[str, str] | None] = {"stats": """
every {timespan} {{
  ts = round(time, {timespan})
  summarize ts, event_count=count_distinct({field}), {groupby}
}}
"""}
    value_count_aggregation_expression: ClassVar[dict[str, str] | None] = {"stats": """
every {timespan} {{
  ts = round(time, {timespan})
  summarize ts, aggr_field=distinct({field}){groupby}
}}
"""}
    temporal_aggregation_expression: ClassVar[dict[str, str] | None] = {
        "stats": "| eval timebucket=date_trunc({timespan}, @timestamp) | stats event_type_count=count_distinct(event_type){groupby}"
    }

    timespan_mapping: ClassVar[dict[str, str] | None] = {
        "s": "s",
        "m": "min",
        "h": "h",
        "d": "d",
        "w": "w",
        "M": "mo",
        "y": "y",
    }

    referenced_rules_expression: ClassVar[dict[str, str] | None] = {"stats": "{ruleid}"}
    referenced_rules_expression_joiner: ClassVar[dict[str, str] | None] = {"stats": ","}

    groupby_expression_nofield: ClassVar = {"stats": " "}
    groupby_expression: ClassVar[dict[str, str] | None] = {"stats": "{fields}"}
    groupby_field_expression: ClassVar[dict[str, str] | None] = {"stats": "{field}"}
    groupby_field_expression_joiner: ClassVar[dict[str, str] | None] = {"stats": ", "}

    event_count_condition_expression: ClassVar[dict[str, str] | None] = {
        "stats": "where event_count {op} {count}"
    }
    value_count_condition_expression: ClassVar[dict[str, str] | None] = {
        "stats": "where length(aggr_field) {op} {count}"
    }
    temporal_condition_expression: ClassVar[dict[str, str] | None] = {
        "stats": "where event_type_count {op} {count}"
    }

    # Query finalization: appending and concatenating deferred query part
    deferred_start: ClassVar[str | None] = (
        "\n| "  # String used as separator between main query and deferred parts
    )
    deferred_separator: ClassVar[str | None] = (
        "\n| "  # String used to join multiple deferred query parts
    )
    deferred_only_query: ClassVar[str] = (
        "*"  # String used as query if final query only contains deferred expression
    )

    # Enable field existence checks for all field-to-value conversions
    # add_field_null_check: ClassVar[bool] = False
    add_field_null_check: ClassVar[bool] = True

    @staticmethod
    def _null_checked_fields(state: ConversionState) -> set[str]:
        """Return the per-rule set of fields that need a null check (created on first use)."""
        # processing_state is typed as Mapping but is a plain dict at runtime
        processing_state = cast(dict[str, Any], state.processing_state)
        return processing_state.setdefault("tenzir_null_checked_fields", set())

    @staticmethod
    def _base_field(field: str) -> str:
        """Field name without the .to_lower() suffix added during conversion."""
        return field.replace(".to_lower()", "")

    @classmethod
    def _condition_fields(cls, item: Any) -> set[str] | None:
        """
        Return the fields referenced by a condition (sub)tree or None if it contains an item
        without a field, e.g. a keyword (value-only) expression.
        """
        if isinstance(item, ConditionFieldEqualsValueExpression):
            return {cls._base_field(item.field)}
        args = getattr(item, "args", None)
        if args is None:
            return None
        fields: set[str] = set()
        for arg in args:
            arg_fields = cls._condition_fields(arg)
            if arg_fields is None:
                return None
            fields |= arg_fields
        return fields

    @classmethod
    def _may_match_missing_field(cls, item: Any) -> bool:
        """
        True if a condition (sub)tree can match events in which its fields are missing: it
        contains a negation, a null value or a field existence check.
        """
        if isinstance(item, ConditionNOT):
            return True
        if isinstance(item, ConditionFieldEqualsValueExpression):
            return isinstance(item.value, (SigmaNull, SigmaExists))
        return any(cls._may_match_missing_field(arg) for arg in getattr(item, "args", None) or [])

    @classmethod
    def _null_check_keeps_semantics(cls, field: str, cond: Any) -> bool:
        """
        A null check for a field in front of the query must not change which events match.
        This is only the case if the field is required by the whole condition: all enclosing
        conditions are AND conditions or OR conditions that only refer to the same field (value
        lists) and whose branches all require the field. Below a NOT, an OR over different fields
        or an OR with a branch that matches missing fields (negation, null value, `exists: false`),
        events without the field can match.
        """
        field = cls._base_field(field)
        node = getattr(cond, "parent", None)
        while node is not None:  # parents also include detection items and identifiers
            if isinstance(node, ConditionNOT):
                return False
            if isinstance(node, ConditionOR) and (
                cls._condition_fields(node) != {field} or cls._may_match_missing_field(node)
            ):
                return False
            node = getattr(node, "parent", None)
        return True

    def _track_field_for_null_check(self, field: str, state: ConversionState, cond: Any) -> None:
        """
        Tracks a field name for null checks to be applied in finalize_query_default().
        This ensures each field is checked for null only once, even if it appears multiple times.
        Fields are only tracked if the null check doesn't change the semantics of the query (see
        _null_check_keeps_semantics()).

        Example:
            Input fields: EventID, EventID, ProcessName
            Deduplicated: EventID, ProcessName
            Output: where EventID != null
                   where ProcessName != null
                   where <main_query>
        """
        if not self.add_field_null_check or isinstance(state, DeferredQueryExpression):
            return
        if not self._null_check_keeps_semantics(field, cond):
            return

        if "to_lower()" in field:
            # Extract original field name without .to_lower() for tracking
            field = field.replace(".to_lower()", "")

        # Add field to set (automatically deduplicates)
        self._null_checked_fields(state).add(field)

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
    ) -> str | DeferredQueryExpression | None:
        """
        Optimize multiple endswith expressions for the same field into a single regex.
        Returns None if optimization cannot be applied.
        """
        # Check all args are endswith expressions for the same field
        args = [arg for arg in cond.args if isinstance(arg, ConditionFieldEqualsValueExpression)]
        if not args or len(args) != len(cond.args):
            return None

        # Get the field from the first arg
        field = args[0].field

        # Check all args reference the same field and are endswith expressions
        for arg in args:
            if arg.field != field or not self._is_endswith_expression(arg):
                return None

        # All checks passed - we can optimize into a regex
        # Extract suffixes (removing leading wildcard)
        suffixes = []
        for arg in args:
            # _is_endswith_expression guarantees a SigmaString value without further wildcards
            suffix = cast(SigmaString, arg.value)[1:]
            # Escape as regular expression first, then as content of a TQL string literal.
            suffixes.append(
                self._tql_string_content("".join(re.escape(str(part)) for part in suffix.s))
            )

        # Build regex pattern: matches any of the suffixes at end
        pattern = f"({'|'.join(suffixes)})$"

        # Track field for null checks
        self._track_field_for_null_check(field, state, cond)

        # Fields that need quoting are accessed with this["..."]? and the result of to_lower()
        # can't be optional-chained.
        chaining = "." if self._needs_field_quoting(field.replace(".to_lower()", "")) else "?."

        # Apply to_lower to field if not already present
        if ".to_lower()" not in field:
            field = f"{field}.to_lower()"

        # Return match_regex expression
        return f'{self.escape_and_quote_field(field)}{chaining}match_regex("(?i){pattern}")'

    def convert_condition_not(
        self, cond: ConditionNOT, state: ConversionState
    ) -> str | DeferredQueryExpression | None:
        """
        Most TQL functions and operators yield null instead of false for missing fields or values
        of another type, e.g. f.ends_with(…), "x" in f or f > 5. not null is null and where drops
        events with null, so the negated expression falls back to false with else: events without
        the field match the negation like in Sigma.
        """
        converted = super().convert_condition_not(cond, state)
        if not isinstance(converted, str):
            return converted
        prefix = self.not_token + self.token_separator
        if not converted.startswith(prefix):  # pragma: no cover
            return converted
        expr = converted[len(prefix) :]
        if cond.args[0].__class__ not in self.precedence:  # not already grouped
            expr = (self.group_expression or "({expr})").format(expr=expr)
        return f"{prefix}({expr} else false)"

    def convert_condition_or(
        self, cond: ConditionOR, state: ConversionState
    ) -> str | DeferredQueryExpression | None:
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
    def _ip_literal(value: object) -> str | None:
        """Return a TQL IP literal if the value is a plain IPv4/IPv6 address string.

        Tenzir parses ``192.168.1.1`` as an ip, so it is emitted unquoted and is never
        lowercased. Only pure string parsing (stdlib ``ipaddress``) is used here; no
        network access, sockets or DNS lookups are ever performed. Strings that merely
        look like addresses (e.g. versions such as ``2.4.31.566``) are rejected.
        """
        if not (
            isinstance(value, SigmaString) and len(value.s) == 1 and isinstance(value.s[0], str)
        ):
            return None
        text = value.s[0]
        if "%" in text:  # IPv6 scope ids are not valid TQL ip literals
            return None
        try:
            return str(ipaddress.ip_address(text))
        except ValueError:
            return None

    @staticmethod
    def _lowercase_value(value: SigmaString) -> None:
        """Lowercase the plain string parts of a SigmaString in place (wildcards stay)."""
        value.s = [item.lower() if isinstance(item, str) else item for item in value.s]

    def _convert_literal_in_expression(
        self,
        literals: list[tuple[ConditionFieldEqualsValueExpression, str]],
        cond: ConditionOR | ConditionAND,
        state: ConversionState,
    ) -> str:
        """Render values that are compared as-is (numbers, IPs): never lowercased."""
        for arg, _ in literals:
            self._track_field_for_null_check(arg.field, state, arg)
        field = self.escape_and_quote_field(literals[0][0].field)
        if len(literals) == 1:
            return f"{field}{self.eq_token}{literals[0][1]}"
        if (
            self.field_in_list_expression is None
            or self.list_separator is None
            or self.or_in_operator is None
            or self.and_in_operator is None
        ):
            raise NotImplementedError("Field in list expressions are not supported by the backend")
        return self.field_in_list_expression.format(
            field=field,
            op=self.or_in_operator if isinstance(cond, ConditionOR) else self.and_in_operator,
            list=self.list_separator.join(literal for _, literal in literals),
        )

    def convert_condition_as_in_expression(
        self, cond: ConditionOR | ConditionAND, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """
        Convert a value list into an in-expression.

        Tenzir's to_lower() only accepts strings and yields null for numbers, IPs and
        lists, so it is applied only to string values. Types follow the Sigma rule:
        numbers and IP addresses are compared as-is, strings are lowercased.
        Mixed lists are split into one expression per type.
        """
        literals: list[tuple[ConditionFieldEqualsValueExpression, str]] = []
        string_args: list[ConditionFieldEqualsValueExpression] = []
        for arg in cond.args:
            if not isinstance(arg, ConditionFieldEqualsValueExpression):
                # the base class raises the appropriate TypeError
                return super().convert_condition_as_in_expression(cond, state)
            ip = self._ip_literal(arg.value)
            if ip is not None:
                literals.append((arg, ip))
            elif isinstance(arg.value, SigmaString):
                string_args.append(arg)
            else:
                literals.append((arg, str(arg.value)))  # numbers etc.: never lowercase

        if literals and string_args:
            if len(string_args) == 1:
                string_part = self.convert_condition_field_eq_val(string_args[0], state)
            else:
                string_part = self.convert_condition_as_in_expression(
                    type(cond)(cast(list[Any], string_args), cond.source), state
                )
            joiner = " or " if isinstance(cond, ConditionOR) else " and "
            parts = [
                self._convert_literal_in_expression(literals, cond, state),
                str(string_part),
            ]
            return (self.group_expression or "({expr})").format(expr=joiner.join(parts))

        if literals:
            return self._convert_literal_in_expression(literals, cond, state)

        for arg in string_args:
            # Track field for null checks
            self._track_field_for_null_check(arg.field, state, arg)

            if ".to_lower()" not in arg.field:
                arg.field = f"{arg.field}.to_lower()"
            if isinstance(arg.value, SigmaString):
                arg.value = arg.value.lower()

        return super().convert_condition_as_in_expression(cond, state)

    def convert_condition_field_eq_val_str(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of field = string value expressions"""
        # Store the original field for null check tracking
        original_field = cond.field

        ip = self._ip_literal(cond.value)
        if ip is not None:
            self._track_field_for_null_check(original_field, state, cond)
            return f"{self.escape_and_quote_field(cond.field)}{self.eq_token}{ip}"

        if ".to_lower()" not in cond.field:
            cond.field = f"{cond.field}.to_lower()"
        if isinstance(cond.value, SigmaString):
            self._lowercase_value(cond.value)
        if self._needs_wildcard_regex(cond.value):
            value: str | DeferredQueryExpression = self._convert_wildcard_regex(
                cond, cast(str, self.wildcard_match_expression)
            )
        else:
            value = super().convert_condition_field_eq_val_str(cond, state)
        self._track_field_for_null_check(original_field, state, cond)
        return value

    def convert_condition_field_eq_val_str_case_sensitive(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of case-sensitive field = string value expressions"""
        if self._needs_wildcard_regex(cond.value):
            return self._convert_wildcard_regex(cond, self.case_sensitive_wildcard_match_expression)
        return super().convert_condition_field_eq_val_str_case_sensitive(cond, state)

    @staticmethod
    def _needs_wildcard_regex(value: Any) -> bool:
        """
        True if a string value contains wildcards that can't be expressed with the startswith,
        endswith or contains expressions.
        """
        if not isinstance(value, SigmaString) or not value.contains_special():
            return False
        starts = value.startswith(SpecialChars.WILDCARD_MULTI)
        ends = value.endswith(SpecialChars.WILDCARD_MULTI)
        if ends and not value[:-1].contains_special():
            return False  # startswith
        if starts and not value[1:].contains_special():
            return False  # endswith
        return not (starts and ends and not value[1:-1].contains_special())

    # Line breaks and tabs are written as escape sequences instead of raw characters, so the
    # generated queries keep one string literal per line.
    _CONTROL_CHAR_ESCAPES: ClassVar[dict[str, str]] = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}

    @classmethod
    def _escape_control_chars(cls, text: str) -> str:
        """Replace line breaks and tabs in TQL string content with escape sequences."""
        for char, escaped in cls._CONTROL_CHAR_ESCAPES.items():
            text = text.replace(char, escaped)
        return text

    @classmethod
    def _tql_string_content(cls, text: str) -> str:
        """Escape a string for use inside a double-quoted TQL string literal."""
        return cls._escape_control_chars(text.replace("\\", "\\\\").replace('"', '\\"'))

    def _convert_wildcard_regex(
        self, cond: ConditionFieldEqualsValueExpression, expression: str
    ) -> str:
        """Convert a string value with wildcards into a regular expression match."""
        regex = []
        for part in cast(SigmaString, cond.value).s:
            if isinstance(part, str):
                regex.append(re.escape(part))
            elif part == SpecialChars.WILDCARD_MULTI:
                regex.append(".*")
            elif part == SpecialChars.WILDCARD_SINGLE:
                regex.append(".")
            else:  # pragma: no cover
                raise SigmaValueError(f"Unsupported special character {part} in value")
        return expression.format(
            field=self.escape_and_quote_field(cond.field),
            regex=self._tql_string_content("".join(regex)),
        )

    def convert_value_str(self, s: SigmaString, state: ConversionState) -> str:
        """
        Convert a string value without wildcards into a TQL string literal. Only backslashes and
        double quotes are escaped, wildcard characters in the value are literal characters.
        """
        converted = s.convert(
            escape_char=self.escape_char,
            wildcard_multi=None,
            wildcard_single=None,
            add_escaped=self.str_quote + self.add_escaped,
            filter_chars=self.filter_chars,
        )
        converted = self._escape_control_chars(converted)
        return self.quote_string(converted) if self.decide_string_quoting(s) else converted

    def convert_value_re(
        self, r: SigmaRegularExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Regular expressions are TQL string literals: line breaks and tabs are escaped."""
        return self._escape_control_chars(cast(str, super().convert_value_re(r, state)))

    # TQL2 keywords and method names that must never receive optional-chaining '?'
    _TQLKW: ClassVar[frozenset] = frozenset(
        {
            "where",
            "this",
            "and",
            "or",
            "not",
            "else",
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
                r"(?:(?<=where )|(?<=and )|(?<=or )|(?<=not )|(?<=\())" r"(\w[\w-]*)(?![\w.(|?-])",
                trail_repl,
                result,
            )
            return result

        # Split the query on double-quoted string literals (which may contain escaped
        # characters such as \" or \\), transform only the non-quoted parts, then reassemble.
        parts = re.split(r'("(?:[^"\\]|\\.)*")', query)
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
        if cls._needs_field_quoting(field):
            return cls._quoted_field(field)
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
        if self.add_field_null_check:
            null_checks = [
                f"{self._add_optional_chaining_to_field(field)} != null"
                for field in sorted(self._null_checked_fields(state))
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

        # Assemble final query: null_checks → assignments → query → drop
        # The null checks come first so to_lower() is never evaluated on null fields.
        result_lines = null_check_lines + assignment_lines + [rewritten]
        if drop_line:
            result_lines.append(drop_line)

        return "\n".join(result_lines)

    def convert_condition_field_eq_val_num(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of field = number value expressions with field null check tracking"""
        original_field = cond.field
        value = super().convert_condition_field_eq_val_num(cond, state)
        self._track_field_for_null_check(original_field, state, cond)
        return value

    def convert_condition_field_eq_val_bool(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of field = bool value expressions with field null check tracking"""
        original_field = cond.field
        value = super().convert_condition_field_eq_val_bool(cond, state)
        self._track_field_for_null_check(original_field, state, cond)
        return value

    def convert_condition_field_eq_val_re(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of field matches regex expressions with field null check tracking"""
        original_field = cond.field
        value = super().convert_condition_field_eq_val_re(cond, state)
        self._track_field_for_null_check(original_field, state, cond)
        return value

    def convert_condition_field_eq_val_cidr(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of field CIDR match expressions with field null check tracking"""
        original_field = cond.field
        value = super().convert_condition_field_eq_val_cidr(cond, state)
        self._track_field_for_null_check(original_field, state, cond)
        return value

    def convert_condition_field_compare_op_val(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of field compare operator expressions with field null check tracking"""
        original_field = cond.field
        value = super().convert_condition_field_compare_op_val(cond, state)
        self._track_field_for_null_check(original_field, state, cond)
        return value

    def finalize_output_default(self, queries: list[Any]) -> Any:
        return list(queries)

    @classmethod
    def _tql_string(cls, text: str) -> str:
        """Return text as double-quoted TQL string literal."""
        return '"' + cls._tql_string_content(text) + '"'

    # Identifiers that can be written as plain TQL field path segments.
    _FIELD_SEGMENT_PATTERN: ClassVar[Pattern] = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
    # Reserved TQL keywords that can't be used as plain field path segments.
    _RESERVED_FIELD_SEGMENTS: ClassVar[frozenset] = frozenset(
        {
            "_",
            "and",
            "as",
            "def",
            "else",
            "false",
            "fn",
            "for",
            "function",
            "if",
            "in",
            "is",
            "let",
            "match",
            "mod",
            "move",
            "not",
            "null",
            "or",
            "return",
            "self",
            "super",
            "this",
            "true",
            "use",
            "while",
        }
    )

    @classmethod
    def _needs_field_quoting(cls, field: str) -> bool:
        """
        A field path can only be written as plain TQL field path if each dot-separated segment
        is an identifier and not a reserved keyword. Other names (whitespace, '-', '@timestamp',
        leading digits, keywords like 'if') are accessed with this["…"].
        """
        return any(
            cls._FIELD_SEGMENT_PATTERN.fullmatch(segment) is None
            or segment in cls._RESERVED_FIELD_SEGMENTS
            for segment in field.split(".")
        )

    @classmethod
    def _quoted_field(cls, field: str) -> str:
        """
        Field access by name for field names that can't be written as plain field paths. Dots
        separate nested fields like in plain field paths: a.b-c → this["a"]?["b-c"]?
        """
        return "this" + "".join(f"[{cls._tql_string(segment)}]?" for segment in field.split("."))

    def escape_and_quote_field(self, field_name: str) -> str:
        """
        Field names with whitespace are accessed with this["field name"]. The .to_lower() suffix
        added during conversion is kept.
        """
        suffix = ".to_lower()" if field_name.endswith(".to_lower()") else ""
        field = field_name[: len(field_name) - len(suffix)]
        if self._needs_field_quoting(field):
            return self._quoted_field(field) + suffix
        return super().escape_and_quote_field(field_name)

    def convert_condition_field_exists(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """this.has() takes the field name as string."""
        return cast(str, self.field_exists_expression).format(
            field=self._tql_string(cond.field)[1:-1]
        )

    def convert_condition_field_not_exists(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """this.has() takes the field name as string."""
        return cast(str, self.field_not_exists_expression).format(
            field=self._tql_string(cond.field)[1:-1]
        )

    def convert_condition_val_re(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """
        TQL has no regular expression search across all fields. Matching against the JSON
        representation of the event would apply the expression to escaped text, so anchors and
        escaped characters would not behave as in Sigma.
        """
        raise SigmaFeatureNotSupportedByBackendError(
            "Regular expression keywords are not supported by the backend.", source=cond.source
        )

    def convert_condition_val_str(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """
        Keywords are searched case-insensitively in the JSON representation of the event. The
        value is JSON-escaped like the values in the JSON representation.
        """
        value = cond.value
        if not isinstance(value, SigmaString):  # pragma: no cover
            raise TypeError(f"Expected SigmaString for cond.value, got {type(value)}")
        if value.contains_special():
            raise SigmaFeatureNotSupportedByBackendError(
                "Keywords with wildcards are not supported by the backend.", source=cond.source
            )
        text = value.convert(escape_char=None, wildcard_multi=None, wildcard_single=None)
        json_text = json.dumps(text.lower(), ensure_ascii=False)[1:-1]
        return cast(str, self.unbound_value_str_expression).format(
            value=self._tql_string(json_text)[1:-1]
        )
