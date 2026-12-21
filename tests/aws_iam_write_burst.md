\# Test notes: IAM write-call burst



\- Logic: one identity makes 2 or more distinct IAM write calls (Create/Delete/Update/Attach/Detach/Put/Add/Remove/Enable/Deactivate/Change/Reset/Set/Upload) within 5 minutes; failed calls count

\- Attack data: web\_admin, 09:15 window, 3 distinct write calls (CreateUser, CreateAccessKey, DeleteAccessKey), all AccessDenied: true positive

\- Benign data: bstoll made 1 write call (UpdateAccessKey); no other identity made IAM writes. Benign maximum = 1 distinct write action, threshold = 2, so margin is one action

\- Sigma-converted SPL matched the hand-written SPL

\- Limitations: thin margin; a legitimate admin rotating a key (CreateAccessKey then DeleteAccessKey) would fire it, so production use needs an admin allowlist; fixed 5-minute bins can split a burst; GetSessionToken is an STS call and is not covered here; read-only IAM calls deliberately excluded

\- ATT\&CK: T1136.003 (Create Account: Cloud Account), T1098 (Account Manipulation). The failed attempts mean no account was actually created

\- The IAM write calls came from a single IP (35.153.154.221), while the RunInstances flood came mostly from 139.198.18.205. Same identity, different IPs for different phases of the attack.

