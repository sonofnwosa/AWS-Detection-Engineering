\# Test notes: Console activity without MFA (policy detections)



\- Purpose: enforce MFA on console users. This is not an attack detection, because the attacker in this dataset (web\_admin) never used the console.

\- Rule 1: successful ConsoleLogin by an IAM user with MFAUsed = No. SPL result: 4 matches, all user/bstoll (09:35:27 from 157.97.121.132; 13:57:22, 14:06:36 and 15:04:44 from 107.77.212.175).

\- Rule 2: IAM write call from a console session (userAgent signin.amazonaws.com) with mfaAuthenticated = false. SPL result: 1 match, user/bstoll UpdateAccessKey (status Inactive) at 09:36:12, which is the administrator deactivating the compromised key during incident response.

\- Sigma-converted queries, run one at a time with earliest=0, returned 4 events (Rule 1) and 1 event (Rule 2), matching the hand-written SPL.

\- Both matches are legitimate activity, so these rules fire only on the defender and detect no attack in this data.

\- No compliant (MFA) users exist in the data, so quietness on compliant sign-ins is untested; false-positive behavior is unmeasured.

\- Limitations: every console sign-in in the data lacks MFA; a real deployment would alert on administrators and privileged roles only, and would suppress known break-glass accounts.

\- ATT\&CK: T1078.004 (Rule 1), T1098 (Rule 2), both as policy mappings

