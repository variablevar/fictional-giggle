# CyberGuard AI — Consultant Field-Trial Interview Guide

Use this guide with the authorised field-trial protocol. It is for discovery, not a sales script. Do not request customer network details.

## Who to recruit

Recruit 5–8 independent IT consultants or MSP operators who perform on-site work for pubs, restaurants, or small offices. Prefer operators who can arrange an authorised assessment within the next month.

Do not recruit direct business owners as the first validation group. The workflow requires an operator who understands scope, incomplete visibility, and evidence limitations.

## Recruitment message

> I am testing an offline-first Android tool for authorised small-business network health checks. It performs bounded checks only after you approve the scope, keeps data local unless you deliberately export it, and does not claim complete visibility. I am looking for consultants to run one authorised site assessment and give candid feedback. This is not a penetration test or a request for customer network data.

## Before the assessment

Ask:

1. What do you use today for a quick on-site network check?
2. What is slow, repetitive, or difficult to document?
3. Which router/AP/controller exports do you commonly consult?
4. What would make an Android tool untrustworthy or unusable for you?
5. Can you obtain explicit client approval for one bounded check?

Record only the operator code and non-identifying answers.

## Observe, do not lead

During the assessment, do not explain away confusing wording immediately. Observe:

- whether the operator understands and approves the scope;
- where they hesitate;
- whether they can distinguish observed evidence from provider-declared inventory;
- whether they can complete a report without help;
- whether they identify a genuine follow-up action;
- whether they expect guaranteed background monitoring.

Use the field-trial record template for timings and outcome codes.

## Post-assessment questions

Ask in this order:

1. What was the most useful part of the workflow?
2. What, if anything, did you not trust?
3. Did any wording overstate what the app knew? Which wording?
4. What action, if any, would you recommend to the client?
5. Would you use this again on a different site? Why or why not?
6. Would you pay for it? At what kind of value point: time saved, client reporting, repeat-visit review, or another reason?
7. Which provider export would be worth supporting first, and why?
8. What would make you stop using it?

Do not ask for passwords, screenshots, customer names, addresses, inventory contents, or network ranges.

## Decision rules after 5–8 sessions

- If operators consistently misunderstand evidence limits, fix language and workflow before adding integrations.
- If report completion is slow, improve the primary assessment journey before adding detection features.
- If one provider export is repeatedly requested, validate its read-only API and source timestamp quality before planning an integration.
- If requests vary widely and no repeat workflow emerges, do not treat feature requests as product-market fit.
- If any scope-safety incident occurs, pause trials and correct the approval flow before recruiting more sessions.
