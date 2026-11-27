"""Step checkpoints so an interrupted run resumes without redoing work.

Owner role: ReliabilityOps
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, Optional


class Checkpoint:
    def __init__(self, path: Optional[str] = None):
        self.path = path
        self.state: Dict[str, Any] = {}
        if path and os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                self.state = json.load(fh)

    def done(self, step: str) -> bool:
        return step in self.state

    def get(self, step: str) -> Any:
        return self.state.get(step)

    def mark(self, step: str, result: Any = True) -> None:
        self.state[step] = result
        if self.path:
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(self.state, fh, sort_keys=True, default=str)
            os.replace(tmp, self.path)
