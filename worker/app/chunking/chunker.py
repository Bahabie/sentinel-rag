"""Section-bounded Parent-Child hierarchical chunker with table header retention."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from uuid import UUID

from worker.app.chunking.types import (
    ChunkDraft,
    ChunkingConfig,
    ChunkRecord,
    TokenCounter,
    default_token_counter,
)
from worker.app.dedup.hashing import (
    compute_chunk_fingerprint,
    compute_deterministic_chunk_id,
    compute_text_sha256,
    normalize_text,
)
from worker.app.parsers.types import NormalizedBBox, ParsedDocument, ParsedElement

_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+")
_MD_TABLE_SEP_RE = re.compile(r"^\|?\s*:?-{2,}:?(?:\s*\|\s*:?-{2,}:?)+\s*\|?$")


@dataclass(frozen=True, slots=True)
class _SpanUnit:
    """Internal text span retaining element kind and visual grounding provenance."""

    text: str
    is_table: bool
    section_path: tuple[str, ...]
    page_no: int | None
    bboxes: tuple[NormalizedBBox, ...]


def _dedupe_bboxes(bboxes: Sequence[NormalizedBBox]) -> tuple[NormalizedBBox, ...]:
    seen: set[NormalizedBBox] = set()
    ordered: list[NormalizedBBox] = []
    for box in bboxes:
        if box not in seen:
            seen.add(box)
            ordered.append(box)
    return tuple(ordered)


def _format_element_text(element: ParsedElement) -> str:
    if element.kind == "heading":
        if element.text.startswith("#"):
            return element.text
        hashes = "#" * max(1, min(element.heading_level or 1, 6))
        return f"{hashes} {element.text}"
    return element.text


def _extract_markdown_table_header(lines: Sequence[str]) -> tuple[str | None, Sequence[str]]:
    if len(lines) >= 2 and "|" in lines[0] and _MD_TABLE_SEP_RE.match(lines[1].strip()):
        header = f"{lines[0]}\n{lines[1]}"
        return header, lines[2:]
    return None, lines


def compute_document_text_sha256(parsed: ParsedDocument) -> str:
    """Compute canonical document-level SHA-256 across normalized structural elements."""
    parts = [
        f"[{' > '.join(el.section_path)}]\n{_format_element_text(el)}"
        for el in parsed.elements
        if el.text
    ]
    return compute_text_sha256("\n\n".join(parts))


class HierarchicalChunker:
    """Splits a ParsedDocument into section-bounded Parent and overlapping Child chunks."""

    def __init__(
        self,
        config: ChunkingConfig | None = None,
        token_counter: TokenCounter = default_token_counter,
    ) -> None:
        self._config = config or ChunkingConfig()
        self._count_tokens = token_counter

    @property
    def config(self) -> ChunkingConfig:
        """Active chunking configuration."""
        return self._config

    def chunk(self, parsed: ParsedDocument) -> tuple[ChunkDraft, ...]:
        """Produce ordered Parent ChunkDrafts followed by linked Child ChunkDrafts."""
        section_groups = self._group_elements_by_section(parsed.elements)
        if not section_groups:
            return ()

        parent_drafts: list[ChunkDraft] = []
        parent_units_list: list[list[_SpanUnit]] = []

        for section_path, group_units in section_groups:
            packed_parents = self._pack_parent_units(group_units)
            for p_units in packed_parents:
                joined_text = normalize_text("\n\n".join(u.text for u in p_units if u.text))
                if not joined_text:
                    continue
                bboxes = _dedupe_bboxes([box for u in p_units for box in u.bboxes])
                page_no = (
                    bboxes[0].page_no
                    if bboxes
                    else next(
                        (u.page_no for u in p_units if u.page_no is not None),
                        None,
                    )
                )
                parent_idx = len(parent_drafts)
                parent_drafts.append(
                    ChunkDraft(
                        chunk_level="parent",
                        chunk_index=parent_idx,
                        parent_index=None,
                        section_path=section_path,
                        text_content=joined_text,
                        token_count=self._count_tokens(joined_text),
                        page_no=page_no,
                        bboxes=bboxes,
                    )
                )
                parent_units_list.append(p_units)

        child_drafts: list[ChunkDraft] = []
        for parent_draft, p_units in zip(parent_drafts, parent_units_list, strict=True):
            children_for_parent = self._build_children_for_parent(
                parent_index=parent_draft.chunk_index,
                section_path=parent_draft.section_path,
                parent_units=p_units,
                starting_child_index=len(child_drafts),
            )
            child_drafts.extend(children_for_parent)

        return (*parent_drafts, *child_drafts)

    def _group_elements_by_section(
        self,
        elements: Sequence[ParsedElement],
    ) -> list[tuple[tuple[str, ...], list[_SpanUnit]]]:
        groups: list[tuple[tuple[str, ...], list[_SpanUnit]]] = []
        for element in elements:
            formatted = normalize_text(_format_element_text(element))
            if not formatted:
                continue
            unit = _SpanUnit(
                text=formatted,
                is_table=(element.kind == "table"),
                section_path=element.section_path,
                page_no=element.page_no,
                bboxes=element.bboxes,
            )
            if groups and groups[-1][0] == element.section_path:
                groups[-1][1].append(unit)
            else:
                groups.append((element.section_path, [unit]))
        return groups

    def _pack_parent_units(self, units: Sequence[_SpanUnit]) -> list[list[_SpanUnit]]:
        max_tokens = self._config.parent_max_tokens
        bounded_units: list[_SpanUnit] = []
        for unit in units:
            if self._count_tokens(unit.text) <= max_tokens:
                bounded_units.append(unit)
            else:
                bounded_units.extend(self._split_oversized_unit(unit, max_tokens=max_tokens))

        packed: list[list[_SpanUnit]] = []
        current: list[_SpanUnit] = []

        for unit in bounded_units:
            if not current:
                current.append(unit)
                continue
            candidate_text = "\n\n".join([*(u.text for u in current), unit.text])
            if self._count_tokens(candidate_text) <= max_tokens:
                current.append(unit)
            else:
                packed.append(current)
                current = [unit]

        if current:
            packed.append(current)
        return packed

    def _build_children_for_parent(
        self,
        *,
        parent_index: int,
        section_path: tuple[str, ...],
        parent_units: Sequence[_SpanUnit],
        starting_child_index: int,
    ) -> list[ChunkDraft]:
        child_max = self._config.child_max_tokens
        overlap_budget = self._config.child_overlap_tokens

        atoms: list[_SpanUnit] = []
        for unit in parent_units:
            atoms.extend(self._split_unit_into_child_atoms(unit, max_tokens=child_max))

        if not atoms:
            return []

        children: list[ChunkDraft] = []
        cursor = 0
        overlap_atoms: list[_SpanUnit] = []

        while cursor < len(atoms):
            first_new_atom = atoms[cursor]
            if first_new_atom.is_table:
                window = [first_new_atom]
                cursor += 1
                overlap_atoms = []
            else:
                prefix = list(overlap_atoms)
                while prefix and (
                    self._count_tokens(self._join_child_atoms([*prefix, first_new_atom]))
                    > child_max
                ):
                    prefix.pop(0)

                window = [*prefix, first_new_atom]
                cursor += 1

                while cursor < len(atoms) and not atoms[cursor].is_table:
                    candidate = [*window, atoms[cursor]]
                    if self._count_tokens(self._join_child_atoms(candidate)) <= child_max:
                        window = candidate
                        cursor += 1
                    else:
                        break

                overlap_atoms = self._select_trailing_overlap(window, overlap_budget=overlap_budget)

            child_text = normalize_text(self._join_child_atoms(window))
            if not child_text:
                continue
            bboxes = _dedupe_bboxes([box for a in window for box in a.bboxes])
            page_no = (
                bboxes[0].page_no
                if bboxes
                else next(
                    (a.page_no for a in window if a.page_no is not None),
                    None,
                )
            )
            children.append(
                ChunkDraft(
                    chunk_level="child",
                    chunk_index=starting_child_index + len(children),
                    parent_index=parent_index,
                    section_path=section_path,
                    text_content=child_text,
                    token_count=self._count_tokens(child_text),
                    page_no=page_no,
                    bboxes=bboxes,
                )
            )

        return children

    def _select_trailing_overlap(
        self,
        window: Sequence[_SpanUnit],
        *,
        overlap_budget: int,
    ) -> list[_SpanUnit]:
        if overlap_budget <= 0:
            return []
        selected: list[_SpanUnit] = []
        for atom in reversed(window):
            if atom.is_table:
                break
            candidate = [atom, *selected]
            if self._count_tokens(self._join_child_atoms(candidate)) <= overlap_budget:
                selected = candidate
            else:
                break
        return selected

    @staticmethod
    def _join_child_atoms(atoms: Sequence[_SpanUnit]) -> str:
        return " ".join(a.text for a in atoms if a.text)

    def _split_unit_into_child_atoms(
        self,
        unit: _SpanUnit,
        *,
        max_tokens: int,
    ) -> list[_SpanUnit]:
        if unit.is_table:
            if self._count_tokens(unit.text) <= max_tokens:
                return [unit]
            return self._split_table_unit(unit, max_tokens=max_tokens)

        sentences: list[str] = []
        for line in unit.text.split("\n"):
            stripped = line.strip()
            if not stripped:
                continue
            for sent in _SENTENCE_SPLIT_RE.split(stripped):
                clean_sent = normalize_text(sent)
                if clean_sent:
                    sentences.append(clean_sent)

        atoms: list[_SpanUnit] = []
        for sent in sentences:
            if self._count_tokens(sent) <= max_tokens:
                atoms.append(
                    _SpanUnit(
                        text=sent,
                        is_table=False,
                        section_path=unit.section_path,
                        page_no=unit.page_no,
                        bboxes=unit.bboxes,
                    )
                )
            else:
                for piece in self._split_plain_text_by_words(sent, max_tokens=max_tokens):
                    atoms.append(
                        _SpanUnit(
                            text=piece,
                            is_table=False,
                            section_path=unit.section_path,
                            page_no=unit.page_no,
                            bboxes=unit.bboxes,
                        )
                    )
        return atoms

    def _split_oversized_unit(
        self,
        unit: _SpanUnit,
        *,
        max_tokens: int,
    ) -> list[_SpanUnit]:
        if unit.is_table:
            return self._split_table_unit(unit, max_tokens=max_tokens)

        atoms = self._split_unit_into_child_atoms(unit, max_tokens=max_tokens)
        packed: list[_SpanUnit] = []
        buffer: list[str] = []
        for atom in atoms:
            candidate = " ".join([*buffer, atom.text]) if buffer else atom.text
            if buffer and self._count_tokens(candidate) > max_tokens:
                packed.append(
                    _SpanUnit(
                        text=normalize_text(" ".join(buffer)),
                        is_table=False,
                        section_path=unit.section_path,
                        page_no=unit.page_no,
                        bboxes=unit.bboxes,
                    )
                )
                buffer = [atom.text]
            else:
                buffer.append(atom.text)

        if buffer:
            packed.append(
                _SpanUnit(
                    text=normalize_text(" ".join(buffer)),
                    is_table=False,
                    section_path=unit.section_path,
                    page_no=unit.page_no,
                    bboxes=unit.bboxes,
                )
            )
        return packed

    def _split_table_unit(self, unit: _SpanUnit, *, max_tokens: int) -> list[_SpanUnit]:
        lines = [ln for ln in unit.text.split("\n") if ln.strip()]
        header, body_rows = _extract_markdown_table_header(lines)
        use_header = header is not None and self._count_tokens(header) < max(1, max_tokens // 2)
        rows_to_pack = list(body_rows) if use_header else lines

        segments: list[_SpanUnit] = []
        current_rows: list[str] = []

        for row in rows_to_pack:
            prefix_lines = [header] if (use_header and header is not None) else []
            candidate_text = "\n".join([*prefix_lines, *current_rows, row])
            if current_rows and self._count_tokens(candidate_text) > max_tokens:
                flushed = "\n".join([*prefix_lines, *current_rows])
                segments.append(
                    _SpanUnit(
                        text=normalize_text(flushed),
                        is_table=True,
                        section_path=unit.section_path,
                        page_no=unit.page_no,
                        bboxes=unit.bboxes,
                    )
                )
                current_rows = []

            single_row_text = "\n".join([*prefix_lines, row])
            if self._count_tokens(single_row_text) > max_tokens:
                for piece in self._split_plain_text_by_words(
                    single_row_text, max_tokens=max_tokens
                ):
                    segments.append(
                        _SpanUnit(
                            text=piece,
                            is_table=True,
                            section_path=unit.section_path,
                            page_no=unit.page_no,
                            bboxes=unit.bboxes,
                        )
                    )
            else:
                current_rows.append(row)

        if current_rows:
            prefix_lines = [header] if (use_header and header is not None) else []
            flushed = "\n".join([*prefix_lines, *current_rows])
            segments.append(
                _SpanUnit(
                    text=normalize_text(flushed),
                    is_table=True,
                    section_path=unit.section_path,
                    page_no=unit.page_no,
                    bboxes=unit.bboxes,
                )
            )

        return segments

    def _split_plain_text_by_words(self, text: str, *, max_tokens: int) -> list[str]:
        words = text.split()
        pieces: list[str] = []
        current: list[str] = []

        for word in words:
            if self._count_tokens(word) > max_tokens:
                if current:
                    pieces.append(" ".join(current))
                    current = []
                step = max(4, max_tokens * 3)
                for idx in range(0, len(word), step):
                    sub = word[idx : idx + step]
                    if sub:
                        pieces.append(sub)
                continue

            candidate = " ".join([*current, word]) if current else word
            if current and self._count_tokens(candidate) > max_tokens:
                pieces.append(" ".join(current))
                current = [word]
            else:
                current.append(word)

        if current:
            pieces.append(" ".join(current))
        return pieces


def finalize_chunk_records(
    *,
    tenant_id: UUID,
    document_id: UUID,
    version_num: int,
    drafts: Sequence[ChunkDraft],
    contextual_prefixes: Sequence[str | None],
) -> tuple[ChunkRecord, ...]:
    """Bind tenant-isolated deterministic UUIDv5 IDs, parent links, and SHA-256 fingerprints."""
    if len(drafts) != len(contextual_prefixes):
        msg = (
            f"ContextEnricher returned {len(contextual_prefixes)} prefixes "
            f"for {len(drafts)} chunk drafts."
        )
        raise ValueError(msg)

    parent_ids_by_index: dict[int, UUID] = {}
    parent_records: list[ChunkRecord] = []

    for draft, raw_prefix in zip(drafts, contextual_prefixes, strict=True):
        if draft.chunk_level != "parent":
            continue
        norm_prefix = normalize_text(raw_prefix) if raw_prefix is not None else None
        if norm_prefix == "":
            norm_prefix = None

        chunk_id = compute_deterministic_chunk_id(
            tenant_id=tenant_id,
            document_id=document_id,
            version_num=version_num,
            section_path=draft.section_path,
            chunk_level="parent",
            chunk_index=draft.chunk_index,
        )
        content_sha = compute_text_sha256(draft.text_content)
        fingerprint = compute_chunk_fingerprint(
            chunk_level="parent",
            section_path=draft.section_path,
            content_sha256=content_sha,
            contextual_prefix=norm_prefix,
        )
        parent_ids_by_index[draft.chunk_index] = chunk_id
        parent_records.append(
            ChunkRecord(
                tenant_id=tenant_id,
                id=chunk_id,
                document_id=document_id,
                version_num=version_num,
                parent_chunk_id=None,
                chunk_level="parent",
                chunk_index=draft.chunk_index,
                section_path=draft.section_path,
                text_content=draft.text_content,
                contextual_prefix=norm_prefix,
                token_count=draft.token_count,
                content_sha256=content_sha,
                chunk_fingerprint=fingerprint,
                page_no=draft.page_no,
                bboxes=draft.bboxes,
            )
        )

    child_records: list[ChunkRecord] = []
    for draft, raw_prefix in zip(drafts, contextual_prefixes, strict=True):
        if draft.chunk_level != "child":
            continue
        if draft.parent_index is None or draft.parent_index not in parent_ids_by_index:
            msg = f"Child chunk {draft.chunk_index} references missing parent {draft.parent_index}."
            raise ValueError(msg)

        norm_prefix = normalize_text(raw_prefix) if raw_prefix is not None else None
        if norm_prefix == "":
            norm_prefix = None

        chunk_id = compute_deterministic_chunk_id(
            tenant_id=tenant_id,
            document_id=document_id,
            version_num=version_num,
            section_path=draft.section_path,
            chunk_level="child",
            chunk_index=draft.chunk_index,
        )
        content_sha = compute_text_sha256(draft.text_content)
        fingerprint = compute_chunk_fingerprint(
            chunk_level="child",
            section_path=draft.section_path,
            content_sha256=content_sha,
            contextual_prefix=norm_prefix,
        )
        child_records.append(
            ChunkRecord(
                tenant_id=tenant_id,
                id=chunk_id,
                document_id=document_id,
                version_num=version_num,
                parent_chunk_id=parent_ids_by_index[draft.parent_index],
                chunk_level="child",
                chunk_index=draft.chunk_index,
                section_path=draft.section_path,
                text_content=draft.text_content,
                contextual_prefix=norm_prefix,
                token_count=draft.token_count,
                content_sha256=content_sha,
                chunk_fingerprint=fingerprint,
                page_no=draft.page_no,
                bboxes=draft.bboxes,
            )
        )

    return (*parent_records, *child_records)
