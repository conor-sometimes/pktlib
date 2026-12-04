"""Write docs/audit-codes.md from the table in src/pktlib/_codes.py.

uv run python scripts/audit_codes.py
"""

from pathlib import Path

from pktlib._codes import markdown

DOC = Path(__file__).resolve().parents[1] / "docs" / "audit-codes.md"

if __name__ == "__main__":
    DOC.write_text(markdown(), encoding="utf-8")
    print(f"wrote {DOC.relative_to(DOC.parents[1])}")
