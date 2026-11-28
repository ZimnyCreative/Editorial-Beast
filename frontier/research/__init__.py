"""Multi-round deep research loop, Castle Gate ResearchAirlock, Keenable client, origin dedup, and DRMax fallback."""

from frontier.research.airlock import (
    MAX_AIRLOCK_QUERY_CHARS,
    TAINT_EXTERNAL_WEB,
    AirlockAdmissionReport,
    AirlockQuery,
    AirlockViolation,
    GoogleGroundingAirlockBackend,
    admit_grounding_response,
    shape_primary_query,
    validate_outbound_query,
)
from frontier.research.drmax import (
    MAX_DRMAX_SUBCAP_USD,
    DeepResearchBudgetError,
    DeepResearchFallback,
)
from frontier.research.keenable import (
    HttpKeenableClient,
    KeenableClient,
    KeenableError,
    KeenableQueryResult,
    KeenableRecord,
    MockKeenableClient,
    load_keenable_api_key,
)
from frontier.research.loop import ResearchBudget, ResearchLoop, ResearchResult, RoundTrace
from frontier.research.origin import (
    canonical_origin_id,
    date_claims_from_sources,
    deduplicate_sources,
)

__all__ = [
    "MAX_AIRLOCK_QUERY_CHARS",
    "MAX_DRMAX_SUBCAP_USD",
    "TAINT_EXTERNAL_WEB",
    "AirlockAdmissionReport",
    "AirlockQuery",
    "AirlockViolation",
    "DeepResearchBudgetError",
    "DeepResearchFallback",
    "GoogleGroundingAirlockBackend",
    "HttpKeenableClient",
    "KeenableClient",
    "KeenableError",
    "KeenableQueryResult",
    "KeenableRecord",
    "MockKeenableClient",
    "ResearchBudget",
    "ResearchLoop",
    "ResearchResult",
    "RoundTrace",
    "admit_grounding_response",
    "canonical_origin_id",
    "date_claims_from_sources",
    "deduplicate_sources",
    "load_keenable_api_key",
    "shape_primary_query",
    "validate_outbound_query",
]
