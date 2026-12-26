\# F6: Leaked access key exposure (detection gap)



\## What happened

\- An AWS Support notice arrived at 09:16:55 UTC saying an access key and secret were publicly available in a GitHub repository (file aws\_credentials.bak), per the hunt notes. The matching email event is in stream:smtp.

\- The key belongs to user/web\_admin, which appears in the 09:08:02 IAM inventory snapshot (aws:description) before the attack.

\- The key had not been used before the attack (per hunt notes; not re-verified here).



\## ATT\&CK mapping

\- T1552.001, Credentials In Files (root cause)



\## Why this is not a SIEM detection rule

1\. The exposure happened on GitHub, outside the logs collected in this lab.

2\. The AWS notice is a lagging indicator: it arrived about 43 seconds after the first attack call (09:16:12) and after the RunInstances flood had begun.

3\. The notice has no sender, recipient or subject fields in this data. The only usable content is the free text in the multi-value field content{}, so any rule would be a keyword match on a generic phrase ("publicly available") that cannot verify the sender and would be noisy in real mail flow. The phrase matches exactly one event in the lab data.



\## What detects or limits the impact instead

\- Detection after misuse: the RunInstances failure burst, denied reconnaissance, IAM write burst and session-token hand-off rules in this repository, all of which fire on the attacker's API activity.

\- Prevention: secret scanning and push protection on repositories, never committing credential files, and blocking backup extensions such as .bak.

\- Blast radius: least-privilege permissions for service users (all of web\_admin's privileged calls were denied, which limited the damage), MFA for sensitive actions, short-lived credentials instead of long-term keys.

\- Response: rotate or deactivate any exposed key immediately; the aws\_ir containment sequence in this data took until 09:36:12 to deactivate the key, 20 minutes after the first attack call.



\## Limitations

\- Based on one day of data and one incident

\- Key creation time and first-use history were not verified from the dataset

\- Only the generic stream fields (bytes, endtime, timestamp) and content{} are extracted for the email, so sender and subject cannot be tested

