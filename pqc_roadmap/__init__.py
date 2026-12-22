"""PQC Roadmap toolkit (beta) by CRIPTOGRAFIA.

Inventory JSON in, CBOM-style table + phased migration roadmap out.
Planning aid only — not a scan, audit, or compliance certification.
"""

from .generator import Finding, analyse, finding_to_dict, render_markdown

__all__ = ["Finding", "analyse", "finding_to_dict", "render_markdown"]
__version__ = "0.1.0"
