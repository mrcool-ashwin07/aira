"""Optional 100% Offline Local LLM Bridge (Ollama on localhost:11434).

AIRA runs 100% deterministically and offline with ZERO LLM required.
When a local Ollama daemon is running on the user's Windows/Linux PC,
this optional bridge can synthesize a crisp plain-language executive note
without sending a single byte to the cloud. Security, evidence IDs, and
confidence math NEVER depend on the LLM.
"""

from __future__ import annotations

import json
import urllib.request
from typing import Any, Dict, List, Optional


class OfflineOllamaBridge:
    def __init__(self, base_url: str = "http://127.0.0.1:11434", timeout_sec: float = 4.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout_sec = timeout_sec

    def detect_local_models(self) -> List[str]:
        """Returns installed local Ollama model names, or [] if Ollama is offline."""
        try:
            req = urllib.request.Request(f"{self.base_url}/api/tags", method="GET")
            with urllib.request.urlopen(req, timeout=1.5) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            return [m.get("name", "") for m in data.get("models", []) if m.get("name")]
        except Exception:
            return []

    def enhance_brief(self, model: str, context_payload: Dict[str, Any]) -> Optional[str]:
        """Generates a concise 3-sentence offline executive note grounded strictly in provided facts."""
        prompt = (
            "You are a calm senior SRE summarizing a verified read-only incident brief. "
            "Use ONLY the facts below. Do NOT invent evidence IDs, root causes, or write actions. "
            "Write 3 concise plain-English sentences for an on-call engineer at 2 AM.\n\n"
            f"VERIFIED_REPORT_JSON:\n{json.dumps(context_payload, indent=2)}"
        )
        body = json.dumps({
            "model": model,
            "prompt": prompt,
            "stream": False,
            "options": {"temperature": 0.15, "num_predict": 160},
        }).encode("utf-8")
        try:
            req = urllib.request.Request(
                f"{self.base_url}/api/generate",
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=18.0) as resp:
                out = json.loads(resp.read().decode("utf-8"))
            text = (out.get("response") or "").strip()
            return text or None
        except Exception:
            return None
