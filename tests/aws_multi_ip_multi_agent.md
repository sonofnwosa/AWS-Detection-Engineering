# Test notes: IAM user from many IPs and user agents (experimental)

## Rule
- Logic: IAM user seen from 3 or more distinct IP addresses and 3 or more distinct user agents within 15 minutes
- Scope: IAM users only (assumed roles are excluded because their addresses change by design); hostname values such as autoscaling.amazonaws.com are excluded
- Files: detections/spl/aws_multi_ip_multi_agent.spl (reference implementation), detections/sigma/aws_multi_ip_multi_agent.yml
- Status: experimental

## Why simpler rules were rejected
- Baseline rule ("new IP or new user agent for an identity"): not feasible, because the dataset covers one day and has no per-identity history
- IP count alone: user/btun reached 7 distinct IPs in one 15-minute window (13:30), more than web_admin's 4, with only 1 user agent, so it would flag btun before the attacker

## Test results
- Test 1 (SPL): one row only. web_admin, 09:15 window, 4 distinct IPs (139.198.18.205, 209.107.196.112, 35.153.154.221, 82.102.18.111), 5 distinct user agents before normalization. True positive.
- Test 2 (Sigma logic): the converted query failed as emitted because the Splunk backend placed stats and bin commands inside multisearch, which only allows streaming commands. A hand-corrected version using append returned the same identity and window (event_type_count = 2). Treat the SPL file as the reference implementation.
- Test 3 (false positives): highest benign windows were btun (7 IPs, 1 agent), splunk_lambda/VPCFlowLogs (3 IPs, 2 agents) and several identities with 2 IPs. Benign maximum for user agents in any window was 2. No benign window met both conditions. 0 false positives.

## User-agent normalization
- CloudTrail records the same user agent with and without square brackets, and Splunk counts these as separate values. The SPL strips them with trim(userAgent,"[]"), giving web_admin 4 distinct agents instead of 5 (Boto3 on Windows Server, two Boto3 versions on Linux with different kernels, and ElasticWolf).
- Sigma has no string-processing step, so the Sigma version still counts the bracketed variant separately and would count 5.
- Re-run the updated SPL to confirm distinct_agents = 4.

## Limitations
- Thresholds were chosen after seeing the one attack in the data, so the rule is tuned to it
- Margin is thin: benign maximum 2 user agents against a threshold of 3
- User agents are attacker-controlled; an attacker using a single tool from many IPs would not trigger the rule
- Fixed 15-minute bins can split an event that straddles a boundary
- Not tested against data containing any other multi-tool compromise or normal multi-device administrators
- Detects unusual speed and variety of sources, not "new" sources, because no baseline exists

## ATT&CK
- T1078.004 (Valid Accounts: Cloud Accounts)