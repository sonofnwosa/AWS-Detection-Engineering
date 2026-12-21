# Test notes: RunInstances failure burst

- Threshold: 10 failed calls per identity per 5-minute window
- Attack data: web_admin, 3 windows of 324, 191 and 61 failed calls (576 total), all alerted
- Benign data: AutoScaling, 6 successful calls, 0 failures, maximum 3 calls per window
- Result: 3 true positives, 0 false positives on this dataset
- Limitations: fixed 5-minute bins can split a burst across a boundary; no benign failures exist in the data, so the threshold is not stress-tested against real noise; success-only volume is also below the threshold
- ATT&CK: T1496 (Resource Hijacking). Cryptomining motive is an inference
- Sigma-converted SPL (Test 3) returned identical results to the hand-written SPL: 3 windows, 576 failed calls