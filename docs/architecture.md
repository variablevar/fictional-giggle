# CyberGuard AI architecture

## Core monitoring

CyberGuard uses Room for local assets, findings, sessions, Suricata-derived events, incidents and reports. Discovery is bounded to an operator-approved private IPv4 scope. It does not passively capture LAN traffic or prove physical device identity.

## Security Investigation (deterministic)

The offline investigation pipeline answers operator questions from local records only:

1. RoomAnalystRepository retrieves a bounded local snapshot.
2. QuestionClassifier selects a fixed supported intent.
3. LocalEvidenceRetriever selects at most ten existing record references.
4. DeterministicAnalyst writes an evidence-grounded response.
5. BoundedResponseValidator removes references not present in the snapshot.
6. The response and user question are persisted in local analyst session/message tables.

Imported event text is treated solely as untrusted evidence. It is never executed, cannot alter incidents, and does not generate arbitrary database queries. **CyberGuard contains no LLM inference**: the Antares/llama.cpp JNI stack, GGUF model management and prompt handling were removed on 2026-11-24 (see `docs/LLM_REMOVAL_AUDIT.md`). Historical analyst messages, including rows whose origin records a legacy inference origin, remain stored and readable.

## Data migrations

Room version 4 includes sequential migrations from v1 through v4. Version 4 adds analyst session and message tables. Deleting an analyst session deletes its messages through repository operations; retained conversations store only questions, responses, and record identifiers—not raw packet contents.

## Limitations

The analyst reports only what is in local application records. It cannot confirm a compromise from a Suricata signature, obtain full LAN visibility, or perform containment actions. HTTPS telemetry requires an explicitly paired source; no unauthenticated listener is opened on the phone.
