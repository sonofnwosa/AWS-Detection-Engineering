# AWS Detection Engineering: from a threat hunt to tested detections



Detection rules (Splunk SPL and Sigma) built from a compromised-AWS-credentials threat hunt on the public Splunk Boss of the SOC v3 (BOTS v3) dataset. Every rule was tested against the data, false positives were measured, and weak rules are labelled as weak.



## What this project is

I hunted a compromised AWS access key in BOTS v3, then turned each finding into a detection and tested it. For each rule the repository has the SPL, the Sigma version, an ATT&CK mapping and test notes with the false-positive measurements.



Rules are only as good as the data they were tested on, and this data is one day from one account. Each test note states what that does and does not prove.



## The incident, in one table

All times are UTC on 2018-08-20, from CloudTrail unless noted.



| Time | Event |
|---|---|
| 09:16:12 | Attack starts: GetSessionToken plus failed CreateUser, CreateAccessKey and DeleteAccessKey from one IP |
| 09:16 | 47 failed RunInstances calls in this minute alone (576 over about 12 minutes) |
| 09:16:55 | AWS Support exposure notice arrives by email (stream:smtp) |
| 09:30:53 | First aws_ir containment command (osquery) |
| 09:36:12 | Access key set to Inactive from the console, without MFA |



## Detections



| Rule | Finding | ATT&CK | Result in test data |
|---|---|---|---|
| aws_runinstances_failure_burst | Mass failed server launches | T1496 | Caught; 0 false positives |
| aws_denied_recon_burst | Denied discovery across many actions | T1526, T1078 | Caught; 0 false positives |
| aws_iam_write_burst | Failed account and key manipulation | T1136.003, T1098 | Caught; thin margin |
| aws_session_token_handoff | Temporary credentials minted then used from another IP | T1078.004, T1550.001 | Caught; weak benign baseline |
| aws_multi_ip_multi_agent (experimental) | One identity from many IPs and tools | T1078.004 | Caught; tuned to one attack |
| aws_no_mfa_console (2 rules, policy) | Console activity without MFA | T1078.004, T1098 | Fires only on the legitimate admin |
| aws_ir_key_compromise_response (informational) | Containment tool executed | none | 3 matches, as expected |



Full detail (logic, data source, test result, false-positive notes) is in [docs/detections-table.md](docs/detections-table.md). Per-rule test notes are in [tests/](tests/).



## Repository layout

```

detections/spl/     reference SPL for every rule

detections/sigma/   Sigma rules (correlation rules where a count or sequence is needed)

pipelines/          custom Sigma pipeline mapping generic fields to osquery data

docs/               benign activity profile, detections table, F6 gap note

tests/              test notes and false-positive measurements per rule

```



## Lab setup

\- Splunk Enterprise in Docker on Windows 11, 16 GB RAM, WSL memory capped at 6 GB, 2 CPU cores. Searches are slow, so queries filter on index and sourcetype first.

\- Dataset: BOTS v3 loaded as `index=botsv3` (about 1.9 million events, 107 sourcetypes). All events are from 2018-08-20, so searches need `earliest=0`.

\- Rules use `aws:cloudtrail` (6,571 events, 17 identities), `osquery:results`, `stream:smtp` and `aws:description`.

\- Python 3.13 with `sigma-cli` and the Splunk backend:

 ```

 pip install sigma-cli

 sigma plugin install splunk

 ```

\- Everything is free and runs locally; no cloud account is used.



## Reproduce a test

1\. Run the SPL from `detections/spl/` in Splunk and compare with the numbers in the matching file in `tests/`.

2\. Validate and convert the Sigma rule:

  ```

  sigma check detections\sigma\aws_runinstances_failure_burst.yml

  sigma convert -t splunk --without-pipeline detections\sigma\aws_runinstances_failure_burst.yml

  ```

  The converter does not add an index, sourcetype or `earliest=0`. Add `index=botsv3 sourcetype=aws:cloudtrail earliest=0` before running the result, and run multiple converted queries one at a time.

3\. For the osquery rule, use the pipeline:

  ```

  sigma convert -t splunk -p pipelines\osquery_botsv3.yml detections\sigma\aws_ir_key_compromise_response.yml

  ```

  The pipeline hard-codes the lab index, sourcetype and event table, so change it for any other environment.



## Engineering notes: what testing showed

\- **Error type matters more than failure rate.** Counting failures flags the attacker, but counting different failed actions without filtering for permission errors fires 10 times on benign identities (S3 "not configured" errors). Filtering to AccessDenied and UnauthorizedOperation removed all of them.

\- **One signal was not enough for the multi-IP rule.** One benign user reached 7 IPs in a 15-minute window, more than the attacker's 4. Requiring several user agents as well separated them, but with a margin of one, so the rule is labelled experimental.

\- **User-agent counts needed cleaning.** The same agent appears with and without square brackets, which inflated the count from 4 to 5. The SPL normalizes it; Sigma cannot.

\- **Sigma and the Splunk backend disagree in places.** Chained correlations are converted into a `multisearch` query that Splunk rejects, so the SPL files are the reference implementations, and some refinements (such as comparing IP addresses) exist only in SPL.

\- **The MFA rules do not detect this attack.** The attacker used API keys, never the console, and no user in the data ever signs in with MFA. They are policy rules, and the tests show they fire only on the defender.

\- **A converted rule can silently return nothing.** Every converted query was run and compared with the hand-written SPL, including time range and field values.



## Not built, and why

\- **New-IP / new-user-agent baseline rule:** needs per-identity history; the data covers one day.

\- **Email alert for the leaked key (F6):** the notice arrives about 43 seconds after the first attack call, exposes no sender or subject fields, and the exposure happened on GitHub outside these logs. See [docs/f6-leaked-key-detection-gap.md](docs/f6-leaked-key-detection-gap.md).



## Limitations

\- One day of data from one account. Thresholds are untested against real operational noise.

\- Most thresholds were chosen after seeing the single attack, so they are tuned to it.

\- Several benign margins are thin (one event or one user agent).

\- Fixed time bins can split an attack that straddles a bin boundary; a sliding window would be better in production.

\- Source-IP evidence is weak: reputation data postdates 2018, and no normal baseline exists for the compromised user.

\- Rule levels are suggestions; a real deployment would tune them to its own environment.



## Possible next steps

\- Replace fixed bins with sliding windows.

\- Test against more datasets and other AWS accounts.

\- Add a data-source check for CloudTrail and osquery log coverage.

