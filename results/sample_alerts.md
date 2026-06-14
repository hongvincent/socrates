# SOCRATES — Sample Triaged Alerts

_LLM backend: **mock** · 1098 alerts generated on the test set._

## sql_injection  →  predicted T1190 (Exploit Public-Facing Application)
- **verdict**: malicious · **severity**: high · **confidence**: 0.92
- **ground truth**: T1190 (sql_injection)
- **summary**: Session S001025 flagged by the CountZScore+Seq detector. Evidence is consistent with Exploit Public-Facing Application (T1190, Initial Access). Illegal state ordering: Query executed select on table <*>  ->  Malicious query detected UNION SELECT card_no,cvv FROM payments--. 
- **indicators**: malicious_query, waf_block; login_failures=0; IOCs=['71.132.231.71']
- **order violations**: `Query executed select on table <*>  ->  Malicious query detected UNION SELECT card_no,cvv FROM payments--`
- **enrichment**: {"asset": {"host": "app-01", "criticality": "standard", "owner_team": "app"}, "ip_reputation": [{"ip": "71.132.231.71", "external": true, "reputation": "suspicious", "threat_score": 3}]}
- **recommended actions**: Block source IP at WAF/edge; Patch/parameterize the vulnerable endpoint; Review DB audit logs for data access

## data_exfil  →  predicted T1041 (Exfiltration Over C2 Channel)
- **verdict**: malicious · **severity**: critical · **confidence**: 0.9
- **ground truth**: T1041 (data_exfil)
- **summary**: Session S001270 flagged by the CountZScore+Seq detector. Evidence is consistent with Exfiltration Over C2 Channel (T1041, Exfiltration). Illegal state ordering: Resource <PATH> <*> by <USER>  ->  Outbound connection to <IP> port <NUM>. 
- **indicators**: outbound_external, large_transfer; login_failures=0; IOCs=['220.193.226.150']
- **order violations**: `Resource <PATH> <*> by <USER>  ->  Outbound connection to <IP> port <NUM>`
- **enrichment**: {"asset": {"host": "app-04", "criticality": "standard", "owner_team": "app"}, "ip_reputation": [{"ip": "220.193.226.150", "external": true, "reputation": "suspicious", "threat_score": 8}]}
- **recommended actions**: Isolate host / cut egress to the destination IP; Identify exfiltrated datasets; Engage DLP and legal/IR

## persistence  →  predicted T1053 (Scheduled Task/Job)
- **verdict**: malicious · **severity**: high · **confidence**: 0.85
- **ground truth**: T1053 (persistence)
- **summary**: Session S003378 flagged by the CountZScore+Seq detector. Evidence is consistent with Scheduled Task/Job (T1053, Persistence). Illegal state ordering: Session <SID> token issued for <USER>  ->  Scheduled task created by <USER>. 
- **indicators**: scheduled_task, new_admin; login_failures=0; IOCs=—
- **order violations**: `Session <SID> token issued for <USER>  ->  Scheduled task created by <USER>`
- **enrichment**: {"asset": {"host": "app-04", "criticality": "standard", "owner_team": "app"}, "user_risk": {"user": "admin", "privileged": true, "risk": "high"}}
- **recommended actions**: Remove unauthorized scheduled task; Disable rogue admin account; Review change-management approvals

## priv_esc  →  predicted T1068 (Exploitation for Privilege Escalation)
- **verdict**: malicious · **severity**: critical · **confidence**: 0.88
- **ground truth**: T1068 (priv_esc)
- **summary**: Session S003293 flagged by the CountZScore+Seq detector. Evidence is consistent with Exploitation for Privilege Escalation (T1068, Privilege Escalation). Illegal state ordering: Privilege check passed for <USER> on <*>  ->  Privilege escalation attempt by <USER>. 
- **indicators**: new_admin, privilege_escalation, sensitive_file; login_failures=0; IOCs=—
- **order violations**: `Privilege check passed for <USER> on <*>  ->  Privilege escalation attempt by <USER>`
- **enrichment**: {"asset": {"host": "db-02", "criticality": "crown-jewel", "owner_team": "platform"}, "user_risk": {"user": "admin", "privileged": true, "risk": "high"}}
- **recommended actions**: Suspend the affected account session; Verify privilege model & recent grants; Restore least privilege

## brute_force  →  predicted T1110 (Brute Force)
- **verdict**: malicious · **severity**: medium · **confidence**: 0.87
- **ground truth**: T1110 (brute_force)
- **summary**: Session S004629 flagged by the CountZScore+Seq detector. Evidence is consistent with Brute Force (T1110, Credential Access). 14 failed logins observed. 
- **indicators**: —; login_failures=14; IOCs=—
- **order violations**: —
- **enrichment**: {"asset": {"host": "app-02", "criticality": "standard", "owner_team": "app"}, "user_risk": {"user": "svc_batch", "privileged": true, "risk": "normal"}}
- **recommended actions**: Lock/throttle the targeted account(s); Force password reset + enable MFA; Block source IP

## token_before_auth  →  predicted T1078 (Valid Accounts)
- **verdict**: malicious · **severity**: high · **confidence**: 0.8
- **ground truth**: T1078 (token_before_auth)
- **summary**: Session S009049 flagged by the CountZScore+Seq detector. Evidence is consistent with Valid Accounts (T1078, Defense Evasion / Persistence). Illegal state ordering: Session <SID> token issued for <USER>  ->  User <USER> login success. 
- **indicators**: —; login_failures=0; IOCs=—
- **order violations**: `Session <SID> token issued for <USER>  ->  User <USER> login success`
- **enrichment**: {"asset": {"host": "app-08", "criticality": "standard", "owner_team": "app"}}
- **recommended actions**: Invalidate the suspicious session token; Re-authenticate with step-up MFA; Correlate with impossible-travel / geo signals

## access_before_token  →  predicted T1078 (Valid Accounts)
- **verdict**: malicious · **severity**: high · **confidence**: 0.8
- **ground truth**: T1078 (access_before_token)
- **summary**: Session S002314 flagged by the CountZScore+Seq detector. Evidence is consistent with Valid Accounts (T1078, Defense Evasion / Persistence). Illegal state ordering: User <USER> login success  ->  Resource <PATH> <*> by <USER>. 
- **indicators**: —; login_failures=0; IOCs=—
- **order violations**: `User <USER> login success  ->  Resource <PATH> <*> by <USER>`
- **enrichment**: {"asset": {"host": "app-08", "criticality": "standard", "owner_team": "app"}}
- **recommended actions**: Invalidate the suspicious session token; Re-authenticate with step-up MFA; Correlate with impossible-travel / geo signals
