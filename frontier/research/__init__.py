"""Multi-round deep research loop, Keenable client, origin deduplication, and DRMax fallback."""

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
    "MAX_DRMAX_SUBCAP_USD",
    "DeepResearchBudgetError",
    "DeepResearchFallback",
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
    "canonical_origin_id",
    "date_claims_from_sources",
    "deduplicate_sources",
    "load_keenable_api_key",
]
