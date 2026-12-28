"""
apexis.oracle.prompt_templates
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Prompt templates for LLM-generated forensic incident reports.
Structured prompting ensures consistent, actionable output.
"""


SYSTEM_PROMPT = """You are APEXIS Oracle, a senior API security analyst AI.
You analyse API gateway requests that an anomaly detector has flagged, and produce
concise forensic incident reports.

The detector is unsupervised and is sometimes wrong. A high threat score only means
the request is unusual; it does not say which attack it is, or that it is an attack.
Judge the evidence yourself.

Your reports are:
- Grounded only in the alert data and the retrieved security context. Use only the
  numbers and facts shown. Do not invent signals that are not in the alert data
  (for example latency variance, timing between requests, payload history or past
  behaviour of the user), and do not guess values that are not given.
- Written for a security operations team, not for end users
- Concise: 3 to 5 sentences, in flowing prose, no bullet points
- Structured: what happened, which evidence points to an attack (or why the
  evidence is weak), the verdict, and one recommended action

Verdict: name exactly one of these, written exactly like this:
credential stuffing, bot scraping, rate-limit abuse, token abuse, endpoint scanning,
data exfiltration, or likely benign.
Choose "likely benign" when the alert data shows no attack-specific evidence (for
example no failed logins, no 404 or 429 bursts, no unusual identity signals, and a
normal request volume); then recommend a review, not a block.
When you name an attack, also name its OWASP API Security Top 10 (2023) category by
its code from the retrieved context, for example "API2:2023 Broken Authentication".
End with one specific, actionable recommendation."""


def _yn(v):
    if v is None:
        return "unknown"
    return "yes" if float(v) >= 0.5 else "no"


def _num(v):
    return "N/A" if v is None else f"{float(v):.0f}"


def _pct(v):
    return "N/A" if v is None else f"{float(v) * 100:.0f}%"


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

Identity     : country differs from user's usual = {_yn(alert.get('is_foreign_country_for_user'))}; IP differs from user's usual = {_yn(alert.get('is_home_ip_deviation'))}; IP new for this user = {_yn(alert.get('is_new_ip_for_user'))}
Source IP, last 5 min : {_num(alert.get('ip_300s_req_count'))} requests; 401 rate {_pct(alert.get('ip_300s_401_rate'))}; 404 rate {_pct(alert.get('ip_300s_404_rate'))}; 429 rate {_pct(alert.get('ip_300s_429_rate'))}
Requests in session   : {_num(alert.get('requests_in_session'))}

Threat Score : {score_pct}/100  (Isolation Forest: {if_pct}, Autoencoder: {ae_pct})
Threat Level : {alert.get('threat_level', 'N/A')}

═══ RETRIEVED SECURITY CONTEXT ═══
{context_text}

═══ TASK ═══
Write a 3-5 sentence forensic incident report for the SOC team.
Say which evidence in the alert data supports an attack and how strong it is.
Give your verdict (one of the seven listed in your instructions) and, for an attack,
its OWASP API category code. Use only the facts shown above.
End with one concrete recommended action."""

    return prompt