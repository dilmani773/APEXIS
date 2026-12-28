"""
apexis.oracle.reporter
~~~~~~~~~~~~~~~~~~~~~~~~
Generates AI forensic incident reports using RAG + Groq (openai/gpt-oss-120b).

Pipeline:
  1. Build query from alert signals
  2. Retrieve top-3 OWASP knowledge chunks via TF-IDF
  3. Build structured prompt (alert data + context)
  4. Call Groq API (free tier — openai/gpt-oss-120b)
  5. Return report string → stored in DB → shown in dashboard

Setup:
  pip install groq
  set GROQ_API_KEY=gsk_...   (Windows PowerShell)
  export GROQ_API_KEY=gsk_... (Linux/Mac)
"""

import os
from oracle.retriever        import get_retriever
from oracle.prompt_templates import SYSTEM_PROMPT, build_report_prompt


def _build_query(alert: dict) -> str:
    """Build a retrieval query from the most suspicious alert signals."""
    parts    = []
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
    if "export" in endpoint or "/all" in endpoint:
        parts.append("data exfiltration bulk download sensitive data")
    if "/admin" in endpoint:
        parts.append("broken function level authorization admin endpoint access")
    if any(b in ua for b in ["python-requests", "scrapy", "curl", "go-http", "axios"]):
        parts.append("bot scraping automated traffic non-browser user agent")
    # Identity signals (added Dec 2026). After the generator fix, stolen tokens
    # come from real foreign countries, not only "XX", so the country code
    # alone no longer finds the token-abuse knowledge.
    if (country == "XX" or alert.get("is_foreign_country_for_user")
            or alert.get("is_home_ip_deviation") or alert.get("is_new_ip_for_user")):
        parts.append("token abuse stolen credential foreign IP geolocation anomaly")
    if payload > 100000:
        parts.append("data exfiltration large payload response sensitive data export")
    if not parts:
        parts.append(f"API security anomaly {level} threat endpoint {endpoint}")

    return " ".join(parts)


def generate_report(alert: dict) -> str:
    """
    Generate a forensic incident report for a single alert.
    Requires GROQ_API_KEY environment variable.
    """
    api_key = os.environ.get("GROQ_API_KEY", "")

    if not api_key:
        return (
            "[Oracle] GROQ_API_KEY not set. "
            "Get a free key at console.groq.com → API Keys, "
            "then run: set GROQ_API_KEY=gsk_... before starting uvicorn."
        )

    try:
        from groq import Groq

        # Step 1 — RAG retrieval
        retriever = get_retriever()
        query     = _build_query(alert)
        chunks    = retriever.retrieve(query, top_k=3)

        # Step 2 — Build prompt
        prompt = build_report_prompt(alert, chunks)

        # Step 3 — Call Groq (openai/gpt-oss-120b — free tier)
        client   = Groq(api_key=api_key)
        response = client.chat.completions.create(
            model    = "openai/gpt-oss-120b",
            messages = [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user",   "content": prompt},
            ],
            # gpt-oss-120b is a reasoning model: its hidden reasoning tokens
            # count toward this limit. With 400 tokens the reasoning often
            # used up the budget, so reports came back empty or cut off.
            # Low reasoning effort plus a larger limit leaves room for the
            # 4 to 5 sentence report itself.
            max_completion_tokens = 2000,
            reasoning_effort      = "low",
            temperature = 0.3,   # low temp = more factual, less creative
        )

        choice = response.choices[0]
        text = (choice.message.content or "").strip()
        if not text:
            return "[Oracle] Report generation failed: empty report"
        if choice.finish_reason == "length":
            return "[Oracle] Report generation failed: report cut off (token limit)"
        return text

    except Exception as e:
        return f"[Oracle] Report generation failed: {str(e)}"


def generate_report_batch(alerts: list) -> list:
    return [generate_report(a) for a in alerts]