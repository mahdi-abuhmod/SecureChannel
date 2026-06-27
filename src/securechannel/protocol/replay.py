"""Strict replay/reordering protection."""

from __future__ import annotations


class StrictReplayProtector:
    """Accept only the exact next sequence number: 0, 1, 2, ..."""

    def __init__(self) -> None:
        self.expected = 0

    def validate(self, sequence_number: int) -> None:
        if sequence_number != self.expected:
            raise ValueError(
                f"invalid sequence number {sequence_number}; expected {self.expected}"
            )

    def mark_accepted(self, sequence_number: int) -> None:
        self.validate(sequence_number)
        self.expected += 1
