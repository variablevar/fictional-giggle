# CyberGuard AI architecture

## Core monitoring

CyberGuard uses Room for local assets, findings, sessions, Suricata-derived events, incidents and reports. Discovery is bounded to an operator-approved private IPv4 scope. It does not passively capture LAN traffic or prove physical device identity.

## Security Analyst

Sprint 5 adds an offline-first analyst pipeline:

1. RoomAnalystRepository retrieves a bounded local snapshot.
2. QuestionClassifier selects a fixed supported intent.
3. LocalEvidenceRetriever selects at most ten existing record references.
4. DeterministicAnalyst writes an evidence-grounded response.
5. BoundedResponseValidator removes references not present in the snapshot.
6. The response and user question are persisted in local analyst session/message tables.

Imported event text is treated solely as untrusted evidence. It is never executed, cannot alter incidents, and does not generate arbitrary database queries. The optional LLM interface is explicitly Not installed; it does not substitute canned model output.

## Local model boundary (Sprint 6)

`LocalModelManager` performs real model-file handling: Storage Access Framework import, GGUF magic validation, SHA-256 calculation, app-private storage, state reporting, and removal. It does not load or execute an imported model.

`EvidenceBoundedAnalyst` is the only local-inference boundary. It starts from deterministic evidence selection, limits prompt content to ten validated records, labels imported records as untrusted data, bounds question and prompt length, and retains the independently validated evidence list. If `LlmInferenceProvider` is unavailable, cancelled, or fails, it returns deterministic analysis unchanged. Model-generated identifiers are never used for navigation.

No native GGUF runtime, model binary, or benchmark result is included in this repository. Consequently Local AI is intentionally reported as unavailable; an imported model remains inert until a tested native runtime is linked.

## Data migrations

Room version 4 includes sequential migrations from v1 through v4. Version 4 adds analyst session and message tables. Deleting an analyst session deletes its messages through repository operations; retained conversations store only questions, responses, and record identifiers—not raw packet contents.

## Limitations

The analyst reports only what is in local application records. It cannot confirm a compromise from a Suricata signature, obtain full LAN visibility, or perform containment actions. HTTPS telemetry requires an explicitly paired source; no unauthenticated listener is opened on the phone.
