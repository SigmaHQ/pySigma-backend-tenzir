# DCSO - pySigma-backend-tenzir
# Copyright (c) 2024,2025 DCSO GmbH

from sigma.pipelines.base import Pipeline
from sigma.pipelines.common import logsource_windows, windows_logsource_mapping
from sigma.processing.conditions import (
    ExcludeFieldCondition,
    IncludeFieldCondition,
    LogsourceCondition,
    RuleProcessingItemAppliedCondition,
)
from sigma.processing.pipeline import (
    ProcessingItem,
    ProcessingPipeline,
    QueryPostprocessingItem,
)
from sigma.processing.postprocessing import (
    EmbedQueryTransformation,
)
from sigma.processing.finalization import ConcatenateQueriesFinalizer
from sigma.processing.transformations import (
    AddConditionTransformation,
    DetectionItemFailureTransformation,
    FieldMappingTransformation,
    RuleFailureTransformation,
    SetStateTransformation,
)

# TODO: the following code is just an example extend/adapt as required.
# See https://sigmahq-pysigma.readthedocs.io/en/latest/Processing_Pipelines.html for further documentation.


@Pipeline
def tenzir_pipeline() -> (
    ProcessingPipeline
):  # Processing pipelines should be defined as functions that return a ProcessingPipeline object.
    return ProcessingPipeline(
        name="tenzir example pipeline",
        allowed_backends=frozenset(),  # Set of identifiers of backends (from the backends mapping) that are allowed to use this processing pipeline. This can be used by frontends like Sigma CLI to warn the user about inappropriate usage.
        priority=20,  # The priority defines the order pipelines are applied. See documentation for common values.
        items=[
            ProcessingItem(  # This is an example for processing items generated from the mapping above.
                identifier=f"tenzir_windows_{service}",
                transformation=AddConditionTransformation({"source": source}),
                rule_conditions=[logsource_windows(service)],
            )
            for service, source in windows_logsource_mapping.items()
        ]
        + [
            ProcessingItem(  # Field mappings
                identifier="tenzir_field_mapping",
                transformation=FieldMappingTransformation(
                    {
                        "EventID": "event_id",  # TODO: define your own field mappings
                    }
                ),
            )
        ],
        postprocessing_items=[
            QueryPostprocessingItem(
                transformation=EmbedQueryTransformation(prefix="...", suffix="..."),
                rule_condition_linking=any,
                rule_conditions=[],
                identifier="example",
            )
        ],
        finalizers=[ConcatenateQueriesFinalizer()],
    )
