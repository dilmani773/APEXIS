"""
apexis.oracle.reporter
~~~~~~~~~~~~~~~~~~~~~~~~
Generates AI forensic incident reports using RAG + Claude API.

Pipeline per alert:
  1. Build a query from alert fields (IP, endpoint, status, score)
  2. Retrieve top-3 relevant knowledge chunks from FAISS index
  3. Build structured prompt (alert data + retrieved context)
  4. Call Claude claude-sonnet-4-20250514 via Anthropic API
  5. Return the generated report string

The report is then stored in the alerts DB (llm_report column)
and displayed in the React IncidentPanel.
"""

import os
import re
from oracle.retriever       import get_retriever
from oracle.prompt_templates import SYSTEM_PROMPT, build_report_prompt


def _build_query(alert: dict) -> str:
    """
    Build a natural language query from alert fields
    for RAG retrieval. Captures the most suspicious signals.
    """
    parts = []

    endpoint = alert.get("endpoint", "")
    status   = alert.get("status_code", 200)
    ua       = alert.get("user_agent", "").lower()
    country  = alert.get("country_code", "")
    payload  = alert.get("payload_size_b", 0)
    level    = alert.get("threat_level", "")

    if status == 401:
        parts.append("credential stuffing brute force login attack authentication failure")
    if status == 404:
        parts.append("endpoint scanning probing undocumented paths enumeration")
    if status == 429:
        parts.append("rate limit abuse excessive requests IP rotation")
    if "export" in endpoint or "all" in endpoint:
        parts.append("data exfiltration bulk download sensitive data")
    if "/admin" in endpoint:
        parts.append("broken function level authorization admin endpoint access")
    if any(b in ua for b in ["python-requests", "scrapy", "curl", "go-http", "axios"]):
        parts.append("bot scraping automated traffic non-browser user agent")
    if country == "XX":
        parts.append("token abuse stolen credential foreign IP geolocation anomaly")
    if payload > 100000:
        parts.append("data exfiltration large payload response sensitive data export")

    if not parts:
        parts.append(f"API security anomaly {level} threat endpoint {endpoint}")

    return " ".join(parts)


def generate_report(alert: dict) -> str:
    """
    Generate a forensic incident report for a single alert.
    Returns the report string, or an error message if API call fails.
    """
    try:
        import anthropic
        client = anthropic.Anthropic()   # reads ANTHROPIC_API_KEY from env

        # RAG: retrieve relevant context
        retriever = get_retriever()
        query     = _build_query(alert)
        chunks    = retriever.retrieve(query, top_k=3)

        # Build prompt
        prompt = build_report_prompt(alert, chunks)

        # Call Claude
        message = client.messages.create(
            model      = "claude-sonnet-4-20250514",
            max_tokens = 400,
            system     = SYSTEM_PROMPT,
            messages   = [{"role": "user", "content": prompt}],
        )

        report = message.content[0].text.strip()
        return report

    except anthropic.AuthenticationError:
        return "[Oracle] API key not configured. Set ANTHROPIC_API_KEY environment variable."
    except Exception as e:
        return f"[Oracle] Report generation failed: {str(e)}"


def generate_report_batch(alerts: list[dict]) -> list[str]:
    """Generate reports for multiple alerts (sequential)."""
    return [generate_report(a) for a in alerts]