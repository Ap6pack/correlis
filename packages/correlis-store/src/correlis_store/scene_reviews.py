"""Analyst review annotations for Attack Scenes.

Relationship reviews (confirm, reject, suppress) do not change scene membership
or state. This module reports them alongside scenes so analysts can see which
parts of a scene's graph are disputed. Like relationship reviews themselves, the
summaries are derived at read time and need no projector run.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from .analyst_actions import SessionSource
from .models import AttackSceneRelationshipRecord
from .relationship_actions import (
    RelationshipReview,
    RelationshipReviewStatus,
    get_relationship_reviews,
)

SCENE_ID_PREFIX = "scene:"
DISPUTED_STATUSES = frozenset(
    {RelationshipReviewStatus.REJECTED, RelationshipReviewStatus.SUPPRESSED}
)


def scene_root_relationship_id(scene_id: str) -> str | None:
    """Return the root relationship ID encoded in a ``correlis-root-chain`` scene ID."""

    if not scene_id.startswith(SCENE_ID_PREFIX):
        return None
    return scene_id[len(SCENE_ID_PREFIX) :] or None


@dataclass(frozen=True, slots=True)
class SceneReviewSummary:
    root_relationship_id: str | None
    root_review_status: RelationshipReviewStatus | None
    relationship_count: int
    confirmed: int
    rejected: int
    suppressed: int
    unreviewed: int

    @property
    def disputed(self) -> bool:
        """Whether any member relationship is rejected or suppressed."""

        return self.rejected + self.suppressed > 0

    @property
    def root_disputed(self) -> bool:
        return self.root_review_status in DISPUTED_STATUSES


def summarize_scene_reviews(
    scene_id: str,
    member_relationship_ids: Iterable[str],
    reviews: dict[str, RelationshipReview],
) -> SceneReviewSummary:
    members = list(dict.fromkeys(member_relationship_ids))
    counts = dict.fromkeys(RelationshipReviewStatus, 0)
    for rid in members:
        counts[reviews[rid].status] += 1
    root = scene_root_relationship_id(scene_id)
    root_status = reviews[root].status if root is not None and root in reviews else None
    return SceneReviewSummary(
        root_relationship_id=root if root_status is not None else None,
        root_review_status=root_status,
        relationship_count=len(members),
        confirmed=counts[RelationshipReviewStatus.CONFIRMED],
        rejected=counts[RelationshipReviewStatus.REJECTED],
        suppressed=counts[RelationshipReviewStatus.SUPPRESSED],
        unreviewed=counts[RelationshipReviewStatus.UNREVIEWED],
    )


def get_scene_review_summaries(
    session_or_factory: SessionSource,
    *,
    projection_version: str,
    tenant_id: str,
    scene_ids: Iterable[str],
) -> dict[str, SceneReviewSummary]:
    """Summaries for many scenes: one membership query plus one review scan.

    Only scenes that are members of the requested projection version contribute
    relationships; a scene with no stored members gets an all-zero summary.
    """

    wanted = list(dict.fromkeys(scene_ids))
    if not wanted:
        return {}
    owned = not isinstance(session_or_factory, Session)
    session = session_or_factory() if owned else session_or_factory
    try:
        rows = session.execute(
            select(
                AttackSceneRelationshipRecord.scene_id,
                AttackSceneRelationshipRecord.relationship_id,
            ).where(
                AttackSceneRelationshipRecord.projection_version == projection_version,
                AttackSceneRelationshipRecord.tenant_id == tenant_id,
                AttackSceneRelationshipRecord.scene_id.in_(wanted),
            )
        ).all()
        members: dict[str, list[str]] = {scene_id: [] for scene_id in wanted}
        for scene_id, relationship_id in rows:
            members[scene_id].append(relationship_id)
        reviews = get_relationship_reviews(
            session,
            tenant_id=tenant_id,
            relationship_ids={rid for rids in members.values() for rid in rids},
        )
    finally:
        if owned:
            session.close()
    return {
        scene_id: summarize_scene_reviews(scene_id, rids, reviews)
        for scene_id, rids in members.items()
    }
