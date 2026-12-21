\# Test notes: Denied reconnaissance across multiple actions



\- Logic: one identity denied (AccessDenied / UnauthorizedOperation) on 3 or more distinct actions within 15 minutes; RunInstances excluded (covered by the failure burst rule)

\- Attack data: web\_admin, 09:15 window, 53 denied calls, 10 distinct actions, 4 source IPs: true positive

\- Benign data: no benign identity produced any permission-denied error, so 0 false positives

\- Sigma-converted SPL returned the same result as the hand-written SPL

\- Without the error-type filter, a distinct-failed-actions rule at threshold 3 fires on 10 benign windows (bstoll 1, splunk\_access 7, AWSConfig-Describe 2) because of NoSuch\*/NotFound errors; benign maximum is 6 distinct failed actions

\- Limitations: threshold of 3 is reasoned, not measured, since benign denied events are zero; fixed 15-minute bins can split a longer attack; error code list covers only the two denial codes seen in this data; a new admin or misconfigured role would trigger it in production and would need an allowlist

\- ATT\&CK: T1526 (Cloud Service Discovery), T1078 (Valid Accounts)

