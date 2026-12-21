\# Benign Activity Profile (BOTS v3 CloudTrail)



Dataset: `index=botsv3 sourcetype=aws:cloudtrail`, 6,571 events, 17 identities, single day (2018-08-20).



\## Identities by volume and failure rate

| Identity | Events | Distinct actions | Failures | Failure % |

|---|---|---|---|---|

| user/splunk\_access | 4,091 | 36 | 351 | 8.6 |

| user/web\_admin | 646 | 13 | 629 | 97.4 |

| user/bstoll | 615 | 64 | 60 | 9.8 |

| role/AutoScaling | 279 | 14 | 0 | 0.0 |

| role/AWSConfig-Describe | 148 | 36 | 26 | 17.6 |

| role/configLambdaExecution | 79 | 1 | 0 | 0.0 |

| user/btun | 73 | 20 | 0 | 0.0 |

| splunk\_lambda roles (5) | 22-72 each | 1-2 | 0 | 0.0 |

| Others (4 roles, 1-11 events) | small | 1-4 | 0-1 | n/a |



\## Key observations

\- Highest benign failure rate with meaningful volume: 17.6% (AWSConfig-Describe).

\- One identity with 1 event and 100% failures: failure-percentage rules need a minimum event count.

\- RunInstances: 582 total. 576 web\_admin (all failed), 6 AutoScaling (all succeeded).

\- CreateUser, CreateAccessKey, DeleteAccessKey, GetSessionToken: 1 event each, web\_admin only.

\- GetCallerIdentity: 304 total events, so noisy on its own.

\- DescribeConfigRuleEvaluationStatus: 1,798 events of routine compliance monitoring.

\- splunk\_access's 351 failures are all NoSuch\* errors (missing bucket/policy configuration) from read-only Get calls: benign. Permission-denied errors (AccessDenied, UnauthorizedOperation) are the signal to alert on.



\## Caveat

One day of data and no prior baseline. Thresholds are validated against this dataset only.

