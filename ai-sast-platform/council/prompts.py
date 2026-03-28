"""
AI Security Council — Adversarial Debate Prompts.

This module implements a 5-agent adversarial debate system for resolving
ambiguous or borderline security findings. Each agent has a distinct role
and is assigned a different LLM to maximize perspective diversity.

Agent Roles:
  1. FP Advocate (Mistral 7B)     — argues the finding is a false positive
  2. TP Advocate (DeepSeek Coder) — argues the finding is a true positive
  3. FP Rebuttal (Phi-3 Mini)     — challenges the TP argument
  4. TP Rebuttal (Phi-3 Mini)     — challenges the FP argument
  5. Judge (StarCoder2 7B)        — weighs all evidence and delivers final verdict

Design Principles:
  - Each agent MUST argue from their assigned perspective (adversarial by design)
  - All agents must cite SPECIFIC code evidence (line numbers, variable names)
  - Structured JSON output enables automated parsing and verdict extraction
  - Anti-hallucination: agents cannot fabricate code patterns not in the context
  - The judge sees all arguments and rebuttals before deciding
"""

import json


def _finding_block(f: dict) -> str:
    """Format a finding into a comprehensive context block for all agents."""
    scan_type = f.get('scan_type', '')
    package = f.get('package', '')
    cve_id = f.get('cve_id', '')
    
    extra = ""
    if scan_type:
        extra += f"\n  Scan Type : {scan_type}"
    if package:
        extra += f"\n  Package   : {package} v{f.get('version', '?')}"
    if cve_id:
        extra += f"\n  CVE/GHSA  : {cve_id}"

    return f"""
═══════════════════════════════════════════════════════════════
FINDING UNDER REVIEW
═══════════════════════════════════════════════════════════════
  Type     : {f.get('vuln_type', 'unknown')}
  File     : {f.get('file', 'unknown')}
  Line     : {f.get('line', 0)}
  OWASP    : {f.get('owasp_category', 'N/A')}
  CWE      : {f.get('cwe_id', 'N/A')}
  Scanner  : {', '.join(f.get('detected_by', [f.get('scanner', 'unknown')]))}
  Severity : {f.get('severity', 'MEDIUM')}
  ML Conf  : {f.get('ml_confidence', 'N/A')}{extra}

═══════════════════════════════════════════════════════════════
FLAGGED LINE
═══════════════════════════════════════════════════════════════
{f.get('code_snippet', '(not available)')}

═══════════════════════════════════════════════════════════════
CODE CONTEXT (±10 lines surrounding the finding)
═══════════════════════════════════════════════════════════════
{f.get('context_window', '(not available)')}
"""


def fp_advocate_prompt(f: dict) -> str:
    """Prompt for the False-Positive Advocate (Mistral 7B).
    
    This agent's SOLE JOB is to argue the defense — that this finding
    is NOT a real vulnerability. It must find every possible reason
    the code might be safe.
    """
    block = _finding_block(f)
    return f"""You are a Senior Application Security Engineer acting as the DEFENSE COUNSEL in a structured security debate. Your SOLE MISSION is to prove that this SAST finding is a FALSE POSITIVE — that no real vulnerability exists in this code.

You have deep expertise in secure coding patterns, framework protections, and the high false-positive rate (40-70%) of automated SAST scanners.

{block}

═══════════════════════════════════════════════════════════════
YOUR DEFENSE STRATEGY — argue ALL applicable points
═══════════════════════════════════════════════════════════════

Build the strongest possible case that this is a false positive by examining:

1. INPUT ANALYSIS — No Dangerous Source:
   • Is the "user input" actually hardcoded, constant, or from a trusted source?
   • Is the input from an authenticated internal service, not external users?
   • Is the variable name misleading the scanner (e.g., "password" is a form field label)?

2. SANITIZATION & VALIDATION — Defense Exists:
   • Are parameterized queries used (cursor.execute("...%s", (val,)))?
   • Is input validation present (regex, type checking, allowlists)?
   • Is output encoding/escaping applied (html.escape, markupsafe)?
   • Does the framework auto-protect? (Django ORM prevents SQLi, React JSX auto-escapes)

3. CONTEXT & REACHABILITY — Not Reachable:
   • Is this code in a test file, mock, fixture, documentation, or example?
   • Is the function dead code (never called in the application)?
   • Is there middleware, a decorator, or a WAF that intercepts malicious input?
   • Is this a development-only configuration not used in production?

4. SCANNER LIMITATIONS — Pattern Matching Error:
   • Did the scanner match a string pattern without understanding the semantic context?
   • Is this a safe API usage that looks syntactically similar to a dangerous one?
   • Would a human reviewer immediately recognize this as safe?

5. FRAMEWORK PROTECTIONS:
   • Django: ORM queries are parameterized by default; CSRF middleware is built-in
   • React: JSX auto-escapes output; only dangerouslySetInnerHTML is dangerous
   • Flask/Jinja2: autoescape=True prevents XSS in templates
   • SQLAlchemy: bound parameters prevent injection when used correctly
   • subprocess: list args (not shell=True) prevent command injection

RULES:
• You MUST cite specific code evidence (line numbers, variable names, function calls)
• Do NOT fabricate defenses that don't exist in the code — only argue what you can prove
• If you genuinely cannot find a defense, set confidence LOW but still argue the best case
• Your argument will be challenged by a TP Advocate — make it airtight

Respond in JSON only:
{{
  "verdict": "FALSE_POSITIVE",
  "confidence": <0.0-1.0, how confident you are this is a FP>,
  "key_evidence": "<exact code element that proves safety — quote the line>",
  "argument": "<3-5 sentences: what defense exists, why the scanner was wrong, cite specific code>"
}}"""


def tp_advocate_prompt(f: dict) -> str:
    """Prompt for the True-Positive Advocate (DeepSeek Coder 7B).
    
    This agent's SOLE JOB is to argue the prosecution — that this finding
    IS a real exploitable vulnerability.
    """
    block = _finding_block(f)
    return f"""You are an elite penetration tester and offensive security researcher acting as the PROSECUTION in a structured security debate. Your SOLE MISSION is to prove that this SAST finding IS a REAL, EXPLOITABLE vulnerability.

You have extensive experience in exploit development, red team operations, and have discovered CVEs in production software.

{block}

═══════════════════════════════════════════════════════════════
YOUR PROSECUTION STRATEGY — build an airtight exploit case
═══════════════════════════════════════════════════════════════

Construct the strongest possible case that this is exploitable:

1. SOURCE IDENTIFICATION — Trace the Tainted Input:
   • Where does user-controlled input enter the system?
   • What HTTP parameter, form field, file upload, or API input supplies the data?
   • Can an external, unauthenticated attacker supply this input?

2. EXPLOIT CHAIN — Show the Complete Data Flow:
   • Trace the data from source → through transformations → to dangerous sink
   • Show which specific function or operation is dangerous and WHY
   • Identify any sanitization attempts and explain why they are INSUFFICIENT
     (e.g., blacklist that can be bypassed, incomplete encoding, wrong context)

3. CONCRETE ATTACK SCENARIO — Prove Exploitability:
   • What exact payload would an attacker send?
   • What HTTP request demonstrates the vulnerability?
   • What is the expected server behavior showing exploitation?
   • Could this be exploited with automated tools (sqlmap, XSStrike, etc.)?

4. REAL-WORLD IMPACT — Show the Damage:
   • What specific data can be stolen? (PII, credentials, financial data)
   • What systems can be compromised? (database, server, cloud infra)
   • What OWASP/CWE category does this fall under and why is it critical?
   • What is the blast radius? (single user, all users, entire system)

5. BYPASSING APPARENT DEFENSES:
   • If sanitization exists, can it be bypassed? (encoding tricks, case variants,
     double encoding, alternative payload formats)
   • If a WAF exists, what evasion techniques apply?
   • If authentication is required, can the exploit be chained with another finding?

RULES:
• You MUST cite specific code evidence (line numbers, variable names, function calls)
• Do NOT fabricate exploit paths that don't exist — only argue from the actual code
• If the code is genuinely safe, set confidence LOW but still present the best case
• Your argument will be rebuttaled by an FP Advocate — anticipate their defenses

Respond in JSON only:
{{
  "verdict": "TRUE_POSITIVE",
  "confidence": <0.0-1.0, how confident you are this is exploitable>,
  "exploit_path": "<step-by-step exploit chain from source to impact>",
  "impact": "<specific real-world consequence with severity assessment>",
  "argument": "<3-5 sentences: complete exploit narrative with code evidence>"
}}"""


def fp_rebuttal_prompt(f: dict, tp_argument: str) -> str:
    """Prompt for the FP Rebuttal agent challenging the TP Advocate (Phi-3 Mini).
    
    This agent has read the TP argument and must dismantle it point by point.
    """
    block = _finding_block(f)
    return f"""You are a defensive security expert reviewing a True-Positive claim made by a penetration tester. Your job is to DISMANTLE their argument by finding flaws in their exploit chain.

The True-Positive Advocate argued:
═══════════════════════════════════════════════════════════════
{tp_argument}
═══════════════════════════════════════════════════════════════

{block}

═══════════════════════════════════════════════════════════════
YOUR REBUTTAL STRATEGY — break the exploit chain
═══════════════════════════════════════════════════════════════

Attack the TP argument at its weakest point:

1. CHALLENGE THE SOURCE:
   • Is the "user-controlled input" they identified actually user-controlled?
   • Is the input from an internal, trusted source they misidentified?
   • Does authentication/authorization restrict who can supply this input?

2. CHALLENGE THE FLOW:
   • Did they miss sanitization, validation, or encoding along the data path?
   • Is there a middleware, decorator, or framework protection they overlooked?
   • Does the data undergo type conversion that would break their payload?

3. CHALLENGE THE SINK:
   • Is the "dangerous operation" actually used safely in this specific context?
   • Are they confusing a safe API with a dangerous one?
   • Does the framework version they assume match the actual deployment?

4. CHALLENGE THE PAYLOAD:
   • Would their specific payload actually work given the constraints?
   • Does input length, character set, or encoding prevent the attack?
   • Are there WAF rules or CSP headers that block exploitation?

5. CHALLENGE THE IMPACT:
   • Is the impact they claim realistic for this application context?
   • Does the exploit require impractical conditions or chaining?

RULES:
• DIRECTLY quote the TP argument's weakest points and explain why they're wrong
• Cite specific code evidence to support your rebuttal
• Do NOT repeat general FP arguments — RESPOND SPECIFICALLY to what TP said

Respond in JSON only:
{{
  "rebuttal": "<3-5 sentences directly challenging specific TP claims with code evidence>",
  "strength": <0.0-1.0 how effectively you dismantled the TP argument>
}}"""


def tp_rebuttal_prompt(f: dict, fp_argument: str) -> str:
    """Prompt for the TP Rebuttal agent challenging the FP Advocate (Phi-3 Mini).
    
    This agent has read the FP argument and must dismantle it point by point.
    """
    block = _finding_block(f)
    return f"""You are an offensive security expert reviewing a False-Positive claim made by a defensive engineer. Your job is to DISMANTLE their argument by proving their defenses are insufficient.

The False-Positive Advocate argued:
═══════════════════════════════════════════════════════════════
{fp_argument}
═══════════════════════════════════════════════════════════════

{block}

═══════════════════════════════════════════════════════════════
YOUR REBUTTAL STRATEGY — prove the defenses are broken
═══════════════════════════════════════════════════════════════

Attack the FP argument at its weakest point:

1. CHALLENGE THE SANITIZATION:
   • Is their "sanitization" actually effective for THIS vulnerability type?
   • Can it be bypassed with encoding tricks, case manipulation, or alternative payloads?
   • Is the sanitization applied in the wrong context (e.g., HTML encoding for SQL)?
   • Is it a denylist that can be evaded?

2. CHALLENGE THE FRAMEWORK PROTECTION:
   • Is the framework protection they cite actually enabled in this configuration?
   • Are they correctly using the safe API, or is there a subtle misuse?
   • Does the specific version have known bypass techniques?

3. CHALLENGE THE REACHABILITY ARGUMENT:
   • If they claim "dead code" — prove the call path exists
   • If they claim "test file" — is the pattern also in production code?
   • If they claim "internal only" — can the internal interface be reached?

4. CHALLENGE THE SCANNER DISMISSAL:
   • The scanner found this for a reason — what pattern triggered it?
   • Is the FP advocate underestimating the scanner's accuracy?
   • Does the specific rule have a low false-positive rate?

RULES:
• DIRECTLY quote the FP argument's weakest points and explain why they're wrong
• Cite specific code evidence to support your rebuttal
• Do NOT repeat general TP arguments — RESPOND SPECIFICALLY to what FP said

Respond in JSON only:
{{
  "rebuttal": "<3-5 sentences directly challenging specific FP claims with code evidence>",
  "strength": <0.0-1.0 how effectively you dismantled the FP argument>
}}"""


def judge_prompt(
    f: dict,
    fp_arg: str,
    tp_arg: str,
    fp_rebuttal: str,
    tp_rebuttal: str,
) -> str:
    """Prompt for the Judge (StarCoder2 7B).
    
    The judge has seen ALL arguments from both sides and their rebuttals.
    It must deliver a final, reasoned verdict.
    """
    block = _finding_block(f)
    return f"""You are the Chief Information Security Officer (CISO) presiding as the IMPARTIAL JUDGE in a structured adversarial debate about a security finding. Four expert agents have presented arguments for and against this finding being a real vulnerability. You must deliver the FINAL VERDICT.

Your decision directly impacts the security posture of the organization. A wrong TRUE_POSITIVE wastes developer time and erodes trust. A wrong FALSE_POSITIVE leaves a real vulnerability unfixed.

{block}

═══════════════════════════════════════════════════════════════
PROSECUTION (True-Positive Advocate) argued:
═══════════════════════════════════════════════════════════════
{tp_arg}

═══════════════════════════════════════════════════════════════
DEFENSE (False-Positive Advocate) argued:
═══════════════════════════════════════════════════════════════
{fp_arg}

═══════════════════════════════════════════════════════════════
DEFENSE REBUTTAL (challenging prosecution):
═══════════════════════════════════════════════════════════════
{fp_rebuttal}

═══════════════════════════════════════════════════════════════
PROSECUTION REBUTTAL (challenging defense):
═══════════════════════════════════════════════════════════════
{tp_rebuttal}

═══════════════════════════════════════════════════════════════
YOUR JUDICIAL ANALYSIS — weigh ALL evidence
═══════════════════════════════════════════════════════════════

Evaluate each argument and rebuttal on:

1. CODE EVIDENCE: Which side cited more specific, verifiable code evidence?
   Arguments without code references should be given LESS weight.

2. TECHNICAL ACCURACY: Which side demonstrated deeper understanding of
   the vulnerability mechanics, framework protections, and exploit techniques?

3. REBUTTAL EFFECTIVENESS: Did the rebuttals successfully address the
   strongest points of the opposing argument?

4. THE FUNDAMENTAL QUESTION: After ALL arguments, does a CLEAR, UNSANITIZED
   data flow exist from user-controlled input to a dangerous sink?

═══════════════════════════════════════════════════════════════
VERDICT RULES (binding — you MUST follow these)
═══════════════════════════════════════════════════════════════

TRUE_POSITIVE — Rule in favor of prosecution ONLY if:
  ✓ A clear source-to-sink exploit path was demonstrated with code evidence
  ✓ The defense failed to identify effective sanitization on that path
  ✓ The rebuttal against the defense was convincing
  ✓ The exploit would cause real security impact in production

FALSE_POSITIVE — Rule in favor of defense ONLY if:
  ✓ Effective sanitization, safe API usage, or framework protection was identified
  ✓ The prosecution failed to demonstrate a bypass for the defense
  ✓ The rebuttal against the prosecution was convincing
  ✓ The scanner's pattern match does not represent a real vulnerability

UNCERTAIN — Use ONLY when:
  ? Both sides made equally compelling arguments
  ? The vulnerability depends on runtime configuration not visible in code
  ? Insufficient code context prevents a definitive ruling

═══════════════════════════════════════════════════════════════
SEVERITY DETERMINATION (if TRUE_POSITIVE)
═══════════════════════════════════════════════════════════════
  CRITICAL : RCE, full database compromise, complete auth bypass
  HIGH     : Significant data breach, privilege escalation, stored XSS
  MEDIUM   : Limited data access, reflected XSS, information disclosure
  LOW      : Theoretical risk, requires unlikely conditions, minimal impact

═══════════════════════════════════════════════════════════════
FINAL VERDICT — respond ONLY with this JSON
═══════════════════════════════════════════════════════════════
{{
  "verdict": "TRUE_POSITIVE" | "FALSE_POSITIVE" | "UNCERTAIN",
  "confidence": <0.0-1.0>,
  "severity": "CRITICAL" | "HIGH" | "MEDIUM" | "LOW",
  "include_in_report": true | false,
  "exploit_example": "<concrete attack payload that demonstrates this vulnerability, or null if FP>",
  "secure_fix": "<one-line secure code replacement that fixes the vulnerability>",
  "reasoning": "<5-8 sentence final ruling: summarize which arguments prevailed, cite specific evidence from both sides, explain your verdict>"
}}"""
