\# Test notes: AWS IR tool run against a compromised key (informational)



\- Purpose: marks the start of containment activity; not an attack detection, so no ATT\&CK technique is mapped

\- Data source: osquery process events (pack\_process-monitoring\_proc\_events) on host mars.i-08e52f8b5a034012d; fields columns.cmdline and columns.path

\- Logic: command line contains aws\_ir and key-compromise; the key ID is deliberately not hard-coded

\- Result: 3 matches at 09:30:53, 09:33:59 and 09:35:01, followed by the UpdateAccessKey (Inactive) at 09:36:12

\- Sigma: needs the custom pipeline pipelines/osquery\_botsv3.yml, which maps CommandLine to columns.cmdline and scopes to the lab index, sourcetype and event table. The pipeline hard-codes lab values and must be changed for any other environment.

\- False positives: none in this data; authorized response and drills would match by design, which is why it is informational only

\- Limitations: depends on osquery process monitoring being deployed; matches only this tool's command line, not other response methods

