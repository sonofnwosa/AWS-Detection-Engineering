\# Test notes: Temporary credentials minted and validated (hand-off)



\- Logic: IAM user calls GetSessionToken, then the same identity calls GetCallerIdentity with a temporary (ASIA) key within 5 minutes; SPL also requires 2 or more source IPs

\- Attack data: web\_admin 09:15 bin, 1 token minted, 10 temp-key checks, 2 IPs (35.153.154.221 minted, 139.198.18.205 used): true positive

\- Benign data: no benign identity called GetSessionToken, so 0 false positives is a weak result; splunk\_access's 288 GetCallerIdentity calls do not match the sequence

\- Sigma version converted to Splunk multisearch/temporal ordered logic; cannot compare source IPs across events, so it is less precise than the SPL

\- Limitations: no benign baseline for GetSessionToken; legitimate MFA sessions would match the Sigma version; fixed 5-minute bins

\- ATT\&CK: T1078.004 (Valid Accounts: Cloud Accounts), T1550.001 (Use Alternate Authentication Material: Application Access Token). MITRE's AWS example for T1550.001 uses GetFederationToken rather than GetSessionToken, so the mapping is to the same behavior class (minting a temporary token from a stolen key), not the identical API call.

