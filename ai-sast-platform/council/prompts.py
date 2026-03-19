"""
AI Security Council prompts.

Each function returns a formatted prompt for a specific agent role.
All prompts include:
  - The vulnerability finding
  - The context_window (±10 lines of code)
  - The agent's specific goal

Design principles:
  - Prompts are adversarial — each agent MUST argue one side
  - Structured output requested as JSON so judge can parse cleanly
  - No hallucination escapes: agents must cite specific code evidence
"""

import json


def _finding_block(f: dict) -> str:
    """Format a finding into a markdown block for prompt injection."""
    return f"""
FINDING:
  Type     : {f.get('vuln_type', 'unknown')}
  File     : {f.get('file', 'unknown')}
  Line     : {f.get('line', 0)}
  OWASP    : {f.get('owasp_category', 'N/A')}
  CWE      : {f.get('cwe_id', 'N/A')}
  Scanner  : {', '.join(f.get('detected_by', [f.get('scanner', 'unknown')]))}
  Severity : {f.get('severity', 'MEDIUM')}
  ML Conf  : {f.get('ml_confidence', 'N/A')}

MATCHED LINE:
{f.get('code_snippet', '(not available)')}

CONTEXT (±10 lines):
{f.get('context_window', '(not available)')}
"""


def fp_advocate_prompt(f: dict) -> str:
    """Prompt for the False-Positive Advocate (Mistral 7B)."""
    block = _finding_block(f)
    return f"""You are a security engineer reviewing a potential false positive.
Your SOLE job is to argue that this finding is NOT a real vulnerability.

{block}

Analyze the code and argue it is safe because:
- Is there input sanitization or validation present?
- Is the user-controlled data actually used unsafely?
- Is this code path reachable in practice?
- Are safe libraries or parameterized queries used?
- Is the finding a test file, mock, or documentation example?

Respond in JSON only:
{{
  "verdict": "FALSE_POSITIVE",
  "confidence": <0.0-1.0, how confident you are it is a FP>,
  "key_evidence": "<specific code evidence supporting FP claim>",
  "argument": "<2-4 sentence reasoning>"
}}"""


def tp_advocate_prompt(f: dict) -> str:
    """Prompt for the True-Positive Advocate (DeepSeek Coder 7B)."""
    block = _finding_block(f)
    return f"""You are a penetration tester reviewing a security finding.
Your SOLE job is to prove this IS a real, exploitable vulnerability.

{block}

Build your case by showing:
- Where does user-controlled input enter the system?
- How does it flow to the dangerous operation without sanitization?
- What is the concrete exploit scenario?
- What is the real-world impact (data breach, RCE, auth bypass)?

Respond in JSON only:
{{
  "verdict": "TRUE_POSITIVE",
  "confidence": <0.0-1.0, how confident you are it is a TP>,
  "exploit_path": "<step-by-step exploit chain>",
  "impact": "<real-world consequence>",
  "argument": "<2-4 sentence reasoning>"
}}"""


def fp_rebuttal_prompt(f: dict, tp_argument: str) -> str:
    """Prompt for the FP side's rebuttal against TP Advocate (Phi-3 Mini)."""
    block = _finding_block(f)
    return f"""You are challenging a True-Positive claim.
The True-Positive Advocate argued:

{tp_argument}

{block}

Your job: REBUT the TP argument. Show why the exploit chain is broken or unreachable.
- Is the input actually user-controlled?
- Is there sanitization the TP advocate missed?
- Is the exploit path blocked by framework protections?

Respond in JSON only:
{{
  "rebuttal": "<2-3 sentences challenging the TP argument>",
  "strength": <0.0-1.0 strength of your rebuttal>
}}"""


def tp_rebuttal_prompt(f: dict, fp_argument: str) -> str:
    """Prompt for the TP side's rebuttal against FP Advocate (Phi-3 Mini)."""
    block = _finding_block(f)
    return f"""You are challenging a False-Positive claim.
The False-Positive Advocate argued:

{fp_argument}

{block}

Your job: REBUT the FP argument. Show why the sanitization is insufficient or bypassable.
- Can the "sanitization" be bypassed with certain payloads?
- Is the "safe library" actually used correctly?
- Is the "unreachable path" actually reachable with certain inputs?

Respond in JSON only:
{{
  "rebuttal": "<2-3 sentences challenging the FP argument>",
  "strength": <0.0-1.0 strength of your rebuttal>
}}"""


def judge_prompt(
    f: dict,
    fp_arg: str,
    tp_arg: str,
    fp_rebuttal: str,
    tp_rebuttal: str,
) -> str:
    """Prompt for the Judge (StarCoder2 7B)."""
    block = _finding_block(f)
    return f"""You are the Chief Security Officer acting as judge in a vulnerability debate.

{block}

FALSE-POSITIVE ADVOCATE said:
{fp_arg}

TRUE-POSITIVE ADVOCATE said:
{tp_arg}

FP REBUTTAL (challenging TP):
{fp_rebuttal}

TP REBUTTAL (challenging FP):
{tp_rebuttal}

Weigh all arguments carefully. Give a FINAL VERDICT.

Rules:
- If genuine sanitization is present and effective → FALSE_POSITIVE
- If exploit path is clear and user input is unsanitized → TRUE_POSITIVE
- If genuinely ambiguous (e.g. depends on config) → UNCERTAIN

Respond in JSON only:
{{
  "verdict": "TRUE_POSITIVE" | "FALSE_POSITIVE" | "UNCERTAIN",
  "confidence": <0.0-1.0>,
  "severity": "CRITICAL" | "HIGH" | "MEDIUM" | "LOW",
  "include_in_report": true | false,
  "exploit_example": "<concrete example attack string or payload, or null>",
  "secure_fix": "<one-line secure code replacement>",
  "reasoning": "<3-5 sentence final reasoning citing specific evidence>"
}}"""
