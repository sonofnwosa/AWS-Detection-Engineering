\# Detections table



All rules were tested against index=botsv3 (BOTS v3, one day: 2018-08-20) in a local Splunk. SPL files are the reference implementation. Sigma rules were converted with sigma-cli and the Splunk backend.



| # | Rule | Finding | Logic | ATT\&CK | Data source | Test result | False-positive notes |

|---|---|---|---|---|---|---|---|

| 1 | aws\_runinstances\_failure\_burst | F2 | 10 or more failed RunInstances calls by one identity in 5 minutes | T1496 | aws:cloudtrail | 3 windows flagged (324, 191, 61 failed calls) | 0 FP; benign maximum 3 successful calls per window, 0 failures |

| 2 | aws\_denied\_recon\_burst | F3 | One identity denied (AccessDenied/UnauthorizedOperation) on 3 or more distinct actions in 15 minutes; RunInstances excluded | T1526, T1078 | aws:cloudtrail | web\_admin: 53 denied calls, 10 actions | 0 FP; without the error-type filter, 10 benign windows fire |

| 3 | aws\_iam\_write\_burst | F1 | 2 or more distinct IAM write calls by one identity in 5 minutes, failures included | T1136.003, T1098 | aws:cloudtrail | web\_admin: 3 write calls, all AccessDenied | 0 FP; thin margin (benign maximum 1); key rotation by admins would fire |

| 4 | aws\_session\_token\_handoff | F4 | GetSessionToken by an IAM user then GetCallerIdentity with a temporary key within 5 minutes; SPL also requires 2 or more IPs | T1078.004, T1550.001 | aws:cloudtrail | web\_admin: 1 token minted, 10 temp-key checks, 2 IPs | 0 FP but no benign GetSessionToken exists; Sigma version lacks the IP condition |

| 5 | aws\_multi\_ip\_multi\_agent (experimental) | F5 | IAM user with 3 or more IPs and 3 or more user agents in 15 minutes | T1078.004 | aws:cloudtrail | web\_admin: 4 IPs, 4 normalized agents | 0 FP; benign maximum 2 agents; IP count alone flags btun (7 IPs); tuned to one attack |

| 6a | aws\_no\_mfa\_console: console login | F7 | Successful IAM user console login without MFA (policy rule) | T1078.004 | aws:cloudtrail | 4 matches, all bstoll | Policy rule only; no compliant users in data |

| 6b | aws\_no\_mfa\_console: IAM change | F7 | IAM write call from a console session without MFA (policy rule) | T1098 | aws:cloudtrail | 1 match: bstoll UpdateAccessKey (Inactive) | Matches only the administrator's own response |

| 7 | aws\_ir\_key\_compromise\_response | F7 | aws\_ir with key-compromise in a process command line (informational) | none (defensive) | osquery:results | 3 matches (09:30:53, 09:33:59, 09:35:01) | None in data; authorized response matches by design |

| n/a | F6 leaked key notice | F6 | Not a SIEM rule; documented gap (docs/f6-leaked-key-detection-gap.md) | T1552.001 | stream:smtp, aws:description | Not testable | n/a |



\## Not built, and why

\- New-IP or new-user-agent baseline rule (F5): needs a per-identity history; the dataset covers one day

\- Email-based leaked-key alert (F6): lagging indicator (arrives about 43 seconds after the first attack call), and the email exposes no sender or subject fields, only free text in content{}



\## Known limits

\- One day of data, so thresholds are untested against real operational noise

\- Several rules rely on fixed time bins, which can split an event at a bin boundary

