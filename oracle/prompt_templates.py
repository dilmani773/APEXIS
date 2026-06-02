"""
apexis.oracle.prompt_templates
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Prompt templates for LLM-generated forensic incident reports.
Structured prompting ensures consistent, actionable output.
"""


SYSTEM_PROMPT = """You are APEXIS Oracle, a senior API security analyst AI.
You analyse anomalous API gateway activity and produce concise forensic incident reports.

Your reports are:
- Factual and grounded in the provided alert data and retrieved security context
- Written for a security operations team, not for end users
- Concise — 3 to 5 sentences maximum
- Structured: what happened, why it is suspicious, what attack type it matches, recommended action

Never speculate beyond the data provided. Never use bullet points — write in flowing prose.
Always end with one specific, actionable recommendation."""


def build_report_prompt(alert: dict, retrieved_context: list[dict]) -> str:
    """
    Build the user-turn prompt for incident report generation.
    Injects alert fields + RAG-retrieved knowledge context.
    """

    # Format retrieved context
    context_text = "\n\n".join([
        f"[{i+1}] {chunk['title']}\n{chunk['text'][:600]}"
        for i, chunk in enumerate(retrieved_context)
    ])

    # Format alert features into readable summary
    score_pct   = int(alert.get("threat_score", 0) * 100)
    if_pct      = int(alert.get("if_score", 0) * 100)
    ae_pct      = int(alert.get("ae_score", 0) * 100)

    prompt = f"""Analyse the following API security alert and generate a forensic incident report.

═══ ALERT DATA ═══
Request ID   : {alert.get('request_id', 'N/A')}
Timestamp    : {alert.get('timestamp', 'N/A')}
IP Address   : {alert.get('ip_address', 'N/A')}
User ID      : {alert.get('user_id', 'N/A')}
Endpoint     : {alert.get('endpoint', 'N/A')}
Method       : {alert.get('method', 'N/A')}
Status Code  : {alert.get('status_code', 'N/A')}
Latency (ms) : {alert.get('latency_ms', 'N/A')}
Payload (B)  : {alert.get('payload_size_b', 'N/A')}
Country      : {alert.get('country_code', 'N/A')}
User Agent   : {alert.get('user_agent', 'N/A')}

Threat Score : {score_pct}/100  (Isolation Forest: {if_pct}, Autoencoder: {ae_pct})
Threat Level : {alert.get('threat_level', 'N/A')}

═══ RETRIEVED SECURITY CONTEXT ═══
{context_text}

═══ TASK ═══
Write a 3-5 sentence forensic incident report for the SOC team.
Identify what attack pattern this most closely matches, explain the specific signals
that triggered the high threat score, and give one concrete recommended action."""

    return prompt