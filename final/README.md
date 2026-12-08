# ThreatLens AI

ThreatLens AI is a local Streamlit dashboard for passive threat intelligence and authentication incident triage. Investigate an indicator, analyze suspicious sign-ins, compare evidence across sources, and export an investigation report that explains both the score and its limits.

The project extends the course labs with provider reputation lookups, local OpenSSH and JSONL triage, and a dashboard that combines both kinds of evidence. HW4 covered advisory and asset triage over MCP, HW5 tested prompt injection against the earlier agent, and HW6 analyzed normalized authentication logs offline. ThreatLens combines these ideas in one workflow with two project-owned MCP servers.

## Architecture

```mermaid
flowchart LR
    UI[Streamlit dashboard] --> A[Investigation agent and skill loader]
    A -->|Opaque targets and numeric observations| O[OpenAI tool selection]
    O -->|Tool name and target reference| A
    A --> C[MCP client]
    C -->|stdio| I[Threat intelligence server]
    C -->|stdio| D[Defensive analysis server]
    I -->|Demo| F[Synthetic fixtures]
    I -->|Live lookup| P[VirusTotal, AbuseIPDB, OTX]
    D --> L[Local log analysis and risk scoring]
    A --> R[Markdown and JSON reports]
```

The client starts both servers with the current Python interpreter, discovers their schemas, validates arguments, routes requests, and closes the subprocesses. The agent selects skills by case type. With OpenAI configured, it presents approved tools and opaque target references, executes validated choices through MCP, and returns observations so the model can select another tool or finish. The host computes the risk and recommendations from the recorded evidence. Deterministic mode uses the same local MCP connection, and a case that switches from model-selected to deterministic lookups is labeled **hybrid**.

## Run locally

From the course repository root, use Python 3.11. The project was verified with Python 3.11.9 and the package versions in [requirements.txt](requirements.txt).

**Windows PowerShell**

```powershell
python -m venv final/.venv
& ./final/.venv/Scripts/python.exe -m pip install --upgrade pip setuptools
& ./final/.venv/Scripts/python.exe -m pip install -r final/requirements.txt
& ./final/.venv/Scripts/python.exe -m streamlit run final/app.py --server.address 127.0.0.1
```

**macOS or Linux**

```bash
python3 -m venv final/.venv
final/.venv/bin/python -m pip install --upgrade pip setuptools
final/.venv/bin/python -m pip install -r final/requirements.txt
final/.venv/bin/python -m streamlit run final/app.py --server.address 127.0.0.1
```

Open the local URL Streamlit prints. With the virtual environment activated, the launch command is `python -m streamlit run final/app.py --server.address 127.0.0.1`. Project data and configuration are resolved relative to the source files, so launching from another directory also works when given the path to `app.py`.

### Modes and credentials

| Mode | Setup | What runs |
| --- | --- | --- |
| Offline demo | Choose **Simulated** and leave **Use OpenAI tool calling** off | Two local MCP servers, synthetic reputation, and deterministic tool selection |
| Model-driven demo | Configure OpenAI, choose **Simulated**, and enable **Use OpenAI tool calling** | Real OpenAI tool selection and synthetic reputation returned by MCP |
| Live reputation | Choose **Live** and configure at least one applicable provider | Passive provider requests, with OpenAI or deterministic tool selection |

For credentials, copy `.env.example` to `final/.env` with `Copy-Item final/.env.example final/.env` in PowerShell or `cp final/.env.example final/.env` in a POSIX shell. Use `OPENAI_API_KEY` and `OPENAI_MODEL` for a model your account can access that supports Chat Completions function calling. Set only the applicable provider variables, `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, and `OTX_API_KEY`. Process environment values take precedence. The ignored `.env` file can stay absent for offline use.

Enter a validated IP address, domain name, HTTP(S) URL, or MD5, SHA-1, or SHA-256 hash. Logs can be pasted or uploaded as UTF-8 `.txt`, `.log`, or `.jsonl` files up to 256 KiB. Live log enrichment requires you to enable **Enrich source IPs from findings**. Submit only indicators you are permitted to share with the selected providers.

## Tools and skills

| MCP tool | What it does |
| --- | --- |
| `check_virustotal` | Retrieves existing URL and file-hash reports in live mode and uses synthetic fixtures in demo mode. |
| `check_abuseipdb` | Checks recent community abuse reports for public IPv4 or IPv6 addresses in live mode. |
| `check_otx` | Checks community pulse associations for supported IP addresses, domains, URLs, and hashes. |
| `extract_indicators` | Validates and deduplicates up to 50 indicators locally. |
| `analyze_auth_logs` | Finds failure bursts and successes following failures with timestamped evidence. |
| `calculate_risk_score` | Returns an explainable score, severity, and confidence from recorded evidence. |
| `recommend_actions` | Suggests read-only review steps based on the computed findings. |

The **threat intelligence** skill guides source selection and follow-up when results are weak or conflicting. The **log analysis** skill keeps raw logs local, explains pattern detection, and restricts enrichment to approved source IPs. The **incident reporting** skill requires evidence attribution, uncertainty, and the tool-computed risk. The dashboard lists selected skills and observed actions in **Agent Activity**.

Live integrations use documented GET endpoints. VirusTotal IP and domain tools use demo fixtures because the live report endpoints document scan and dataset inclusion behavior. Live VirusTotal lookups cover existing URL and hash reports. Provider behavior and quotas can change. [VirusTotal URL report](https://docs.virustotal.com/reference/url-info) · [File report](https://docs.virustotal.com/reference/file-info) · [IP report](https://docs.virustotal.com/reference/ip-info) · [Domain report](https://docs.virustotal.com/reference/domain-info) · [AbuseIPDB Check](https://docs.abuseipdb.com/#check-endpoint) · [OTX indicator definitions](https://github.com/AlienVault-OTX/OTX-Python-SDK/blob/master/IndicatorTypes.py)

## Demo walkthrough

Choose a **Sample investigation**, turn OpenAI off for repeatable scores, then select **Investigate**.

| Sample | Expected observation |
| --- | --- |
| High-risk IP | 55/100, high severity, with synthetic signals from multiple sources |
| Low-risk IP | 10/100 and low confidence from a report with no malicious or suspicious verdicts |
| Unknown reputation | No usable evidence and an unknown score |
| Provider failures | Rate limiting, timeout, and service failure with an unknown score |
| Conflicting evidence | 55/100, low confidence, and a provider rate limit |
| Private IP or Invalid IP | An unsupported passive lookup or a validation error |
| Suspicious authentication | Seven events and two findings, 100/100 with synthetic enrichment or 75/100 from logs alone |
| Unsupported log format | Skipped input, no supported events, and an unknown score |
| IPv6 reputation or URL reputation | A normalized indicator and simulated provider evidence |

Use **Threat Intelligence** to distinguish unavailable results from evidence, **Agent Activity** to inspect tool calls, and **Report** to download the same findings as Markdown or JSON. To demonstrate adaptive selection, run the high-risk or conflicting sample with OpenAI enabled and discuss the actual tool order that appears in the trace. Tool order may vary.

## Authentication and scoring

OpenSSH input requires a timezone-aware ISO timestamp and a supported `sshd` success or failure record. JSON Lines accepts four string fields, for example:

```json
{"timestamp":"2026-12-08T18:00:00Z","ip":"203.0.113.42","user":"demo","result":"failure"}
```

Five failures from one source IP within five minutes trigger the burst rule. A successful login after five failures in the same window triggers the second rule when the IP and account match. A success clears the pending failures for that account. Equal timestamps follow input order, and unsupported lines are counted and skipped. Shared IPs, retries, and duplicated log records can contribute to false positives.

For each indicator, the score is `min(100, strongest provider contribution + strongest local finding)`. The report shows the highest scoring indicator and its contributions. Unrelated indicators and multiple providers do not add points together.

| Evidence | Points |
| --- | --- |
| VirusTotal | 55 for five or more malicious verdicts, 30 for other positive verdicts, or 10 for ten or more harmless/undetected verdicts with explicit zero malicious and suspicious verdicts |
| AbuseIPDB | 55 for a confidence score of at least 80 with at least three reports, or 25 for other positive scores with reports |
| OTX | 30 for three or more pulses, or 15 for one or two pulses |
| Local authentication | 40 for a failure burst or 75 for a successful login after failures |

Severity bands are **low** 0–24, **moderate** 25–49, **high** 50–74, and **critical** 75–100. Confidence is assessed separately. A corroborating category can raise confidence, and conflicting signals lower it. Cases with insufficient evidence have no numeric score. Reputation data and log patterns support triage and still require corroboration.

## Security and operating limits

- The dashboard is intended for trusted local use. Bind it to loopback. It has no multi-user authorization or audit storage.
- Provider requests use fixed HTTPS endpoints with redirects disabled. Live lookups reject nonpublic IPs, common local or special-use names, and URLs with query parameters. A public-looking DNS name can still refer to an internal asset. Do not submit private names or URL paths containing secrets.
- Files are investigated by hash. Raw logs and account names remain local. OpenAI receives opaque target references, tool names, aggregate log counts, and filtered numeric observations. The model cannot supply a new lookup target or write the score.
- Report files can contain IP and domain indicators and incident details. Exported URLs expose the authority and redact the path and query. Use the ignored `final/reports/` directory for sensitive local exports.
- The model is limited to eight turns, six lookups, and three log enrichment targets. Model selection has a 30-second deadline, evidence collection has 50 seconds, and investigation execution has 75 seconds. MCP transport and provider calls also have their own timeouts.
- API quota, provider access, unavailable services, unsupported logs, and malformed data can leave partial or unknown results. The demo includes examples of these limitations. Real-world threat feeds can be stale or share sources.

## Verification and rubric

With the project environment activated, run from the repository root:

```bash
python -m pip check
python -m pytest final/tests -q
python final/mcp_client.py
python -m streamlit run final/app.py --server.address 127.0.0.1
```

The tests start both actual MCP servers over stdio, exercise routing and session cleanup, and run Streamlit AppTest against the dashboard. Provider HTTP and OpenAI responses are mocked for automated credentialed-path coverage. The offline demo and fallback require zero provider or OpenAI keys. The advisory scan reported no known vulnerabilities in the verified environment after updating pip to 26.3 and setuptools to 84.2.1.

| Rubric | Verification |
| --- | --- |
| 1–2. Assignment and initialization | Project under `final/`, entry point `app.py`, empty screencast file, initial commit `e52cb09`, and dedicated commits without changes to course-lab files |
| 3–4. Stack and structure | Pinned Python packages, Streamlit, OpenAI SDK, HTTPX, dotenv, and official MCP SDK. The file map below explains the supporting modules. |
| 5. Inputs and case handling | Validation, normalization, extraction, log upload, and sample cases covered in `test_validation.py`, `test_defensive.py`, and `test_dashboard.py` |
| 6. Threat intelligence server | Three MCP tools with documented passive provider routes, normalized status and statistics, mocked provider checks, and live VirusTotal IP/domain restriction documented above |
| 7. Defensive server | Four MCP tools. Tests cover log rules, severity boundaries, correlation, evidence limits, and recommendations. |
| 8. Client | Real stdio setup, discovery, schema validation, routing, timeouts, and cleanup in `test_mcp.py` |
| 9. Skills | Three Markdown skills selected and assembled into the model context, covered in `test_skills.py` and `test_agent.py` |
| 10. Agent | Mocked OpenAI selects a different follow-up based on a real MCP response. Tests cover bounds, rejected requests, timeout, and offline fallback. A credentialed OpenAI run remains manual. |
| 11–12. Dashboard and demo | Streamlit startup and AppTest workflows cover samples, switching cases, upload, metrics, tool trace, limitations, and export payloads. Browser visual inspection remains manual. |
| 13. Secrets | Blank template, process overrides, excluded configuration files, and separate provider and OpenAI credentials |
| 14–15. Reports and limits | One evidence snapshot feeds Markdown and JSON. Tests verify redaction, unknown and partial outcomes, unsupported logs, provider failures, and missing keys. |
| 16. Automated tests | Full pytest suite with real local sessions, mock external HTTP, deterministic results, and no paid calls |
| 17–19. Documentation, Git, and code quality | Setup and walkthrough here, reviewed Python modules, lint and formatting checks, and stage commits listed below |
| 20. Final acceptance | Local and offline paths are verified. Credentialed provider and OpenAI calls, browser review, and screencast submission remain manual. |

## File map and commit walkthrough

| Commit | What to open |
| --- | --- |
| `e52cb09` | Initial `app.py` and `screencast_url.txt` |
| `84b92dc` | `config.py`, `validation.py`, dependency pins, and configuration tests |
| `9f69775` | `servers/threat_intel_server.py` and `samples/demo_intelligence.json` |
| `3c2b41f` | `servers/defensive_server.py`, `defensive_analysis.py`, `defensive_scoring.py`, and `samples/auth.log` |
| `07dfdeb` | `mcp_client.py` lifecycle, discovery, and local demonstration |
| `5199f66` | `skills/` and `skill_loader.py` |
| `71c58e6` | `agent.py` workflow and `agent_policy.py` lookup restrictions |
| `a190829` | `app.py` dashboard and Streamlit interface tests |
| `ea1e487` | `report.py` exports, partial results, and limitation fixtures |
| Stage 10 | README, security review fixes, and regression tests |

The validation, skill-loading, policy, log analysis, and scoring modules keep the dashboard and MCP server entry points focused on orchestration. Tests and fixtures stay inside `final/`.

## Screencast plan

| Time | Show |
| --- | --- |
| 0:00–1:10 | Check out the course repository and show `git log --oneline -- final` and the project directory. |
| 1:10–3:00 | Explain the architecture, both MCP servers, tool discovery, and the role of each skill. |
| 3:00–5:20 | Run the high-risk sample and inspect severity, confidence, evidence, and scoring factors. |
| 5:20–7:20 | Analyze the authentication sample and explain the two findings and the limits of the heuristic. |
| 7:20–9:25 | Show conflicting evidence, an unknown result, invalid input, and both report downloads. |
| 9:25–11:40 | Run an OpenAI-driven investigation with simulated intelligence and show actual follow-up choices and the execution trace. |
| 11:40–13:40 | Walk through the incremental commits, regression tests, and privacy controls. |

Before recording, visually inspect the local dashboard in a browser and run the model-driven demo with your OpenAI credentials. To verify live reputation, configure one provider at a time and check a supported, authorized indicator. Confirm the result or its provider status in Threat Intelligence. Keep credentials out of the recording.

Capture the stage screenshots for your Project Word document. Record and upload the screencast, then add its actual URL to [screencast_url.txt](screencast_url.txt) in Stage 11.
