-- Brightwave Logistics: Insider Risk, Data Access & Phishing Response Investigation
-- MySQL 8.0+ query script. Assumes the five tables already exist in the selected database.
-- Run sections individually and review results. These queries do not delete or update raw data.
-- Confirm exact category/action/status text values in your data before relying on label filters.
-- Database: MySQL
-- Author: Ngukor Ifeoma Rita


/* ================================================================
   A. DATA QUALITY AND EXPLORATION
   ================================================================ */

-- A1a. Row counts for all five tables
SELECT 'employees' AS table_name, COUNT(*) AS total_records FROM employees
UNION ALL SELECT 'systems', COUNT(*) FROM systems
UNION ALL SELECT 'access_logs', COUNT(*) FROM access_logs
UNION ALL SELECT 'email_security_events', COUNT(*) FROM email_security_events
UNION ALL SELECT 'incidents', COUNT(*) FROM incidents;

-- A1b. Access log date range
SELECT MIN(access_timestamp) AS first_access_timestamp,
       MAX(access_timestamp) AS last_access_timestamp
FROM access_logs;

-- A2. Potential duplicate access log rows (duplicate definition: same activity fields;
-- access_id is excluded because it is expected to be unique)
SELECT employee_id, system_id, access_timestamp, action_type, records_accessed,
       access_result, access_location, COUNT(*) AS duplicate_count
FROM access_logs
GROUP BY employee_id, system_id, access_timestamp, action_type, records_accessed,
         access_result, access_location
HAVING COUNT(*) > 1;

-- A3a. Missing values in access_logs
SELECT * FROM access_logs
WHERE employee_id IS NULL OR system_id IS NULL OR access_timestamp IS NULL
   OR action_type IS NULL OR records_accessed IS NULL
   OR access_result IS NULL OR access_location IS NULL;

-- A3b. Negative records accessed
SELECT * FROM access_logs WHERE records_accessed < 0;

-- A3c. Missing employee fields
SELECT * FROM employees
WHERE employee_name IS NULL OR department IS NULL OR job_role IS NULL
   OR hire_date IS NULL OR clearance_level IS NULL OR employment_status IS NULL;

-- A3d. Invalid clearance values
SELECT * FROM employees WHERE clearance_level NOT IN (1, 2, 3, 4);

-- A3e. Missing system fields
SELECT * FROM systems
WHERE system_name IS NULL OR data_classification IS NULL OR owner_department IS NULL;

-- A3f. Missing email-event fields
SELECT * FROM email_security_events
WHERE employee_id IS NULL OR received_timestamp IS NULL
   OR email_category IS NULL OR user_action IS NULL;

-- A3g. Missing incident fields
SELECT * FROM incidents
WHERE incident_type IS NULL OR severity IS NULL
   OR incident_status IS NULL OR reported_timestamp IS NULL;

-- A4. Inspect distinct text values before standardising
-- A5b. access log with system IDs absent from systems
SELECT a.* FROM access_logs a
LEFT JOIN systems s ON s.system_id = a.system_id
WHERE s.system_id IS NULL;

-- A5c. Incidents with missing employee references (NULL employee_id is separately visible)
SELECT i.* FROM incidents i
LEFT JOIN employees e ON e.employee_id = i.employee_id
WHERE i.employee_id IS NOT NULL AND e.employee_id IS NULL;

-- A5d. Incidents with missing system references
SELECT i.* FROM incidents i
LEFT JOIN systems s ON s.system_id = i.system_id
WHERE i.system_id IS NOT NULL AND s.system_id IS NULL;

-- A6a. Email action before email receipt
SELECT * FROM email_security_events
WHERE action_timestamp < received_timestamp;

-- A6b. Incident closed before reported
SELECT * FROM incidents
WHERE closed_timestamp < reported_timestamp;

-- A6c. Employee termination before hire
SELECT * FROM employees
WHERE termination_date < hire_date;

/* ================================================================
   B. DATA ACCESS ACTIVITY
   ================================================================ */

-- B1. Access event counts and granted/denied percentages
SELECT access_result,
       COUNT(*) AS total_events,
       ROUND(COUNT(*) * 100.0 / (SELECT COUNT(*) FROM access_logs), 2) AS percentage
FROM access_logs
GROUP BY access_result;

-- B2. Most-accessed systems and classification
SELECT s.system_name, s.data_classification, COUNT(a.access_id) AS total_accesses
FROM systems s
JOIN access_logs a ON a.system_id = s.system_id
GROUP BY s.system_name, s.data_classification
ORDER BY total_accesses DESC;

-- B3. Activity distribution by action type
SELECT action_type, COUNT(*) AS total_events,
       ROUND(COUNT(*) * 100.0 / (SELECT COUNT(*) FROM access_logs), 2) AS percentage
FROM access_logs
GROUP BY action_type
ORDER BY total_events DESC;

-- B4a. Granted download/export records moved by system
SELECT s.system_name, SUM(a.records_accessed) AS total_records_moved
FROM access_logs a
JOIN systems s ON s.system_id = a.system_id
WHERE a.action_type IN ('Download', 'Export') AND a.access_result = 'Granted'
GROUP BY s.system_name
ORDER BY total_records_moved DESC;

-- B4b. Granted download/export records moved by employee
SELECT e.employee_name, SUM(a.records_accessed) AS total_records_moved
FROM access_logs a
JOIN employees e ON e.employee_id = a.employee_id
WHERE a.action_type IN ('Download', 'Export') AND a.access_result = 'Granted'
GROUP BY e.employee_id, e.employee_name
ORDER BY total_records_moved DESC;

-- B5a. Overall out-of-hours count and percentage (Mon-Fri 08:00-17:59 are business hours)
SELECT COUNT(*) AS total_access_events,
       SUM(CASE WHEN DAYOFWEEK(access_timestamp) IN (1, 7)
                  OR TIME(access_timestamp) < '08:00:00'
                  OR TIME(access_timestamp) >= '18:00:00'
                THEN 1 ELSE 0 END) AS out_of_hours_events,
       ROUND(SUM(CASE WHEN DAYOFWEEK(access_timestamp) IN (1, 7)
                        OR TIME(access_timestamp) < '08:00:00'
                        OR TIME(access_timestamp) >= '18:00:00'
                      THEN 1 ELSE 0 END) * 100.0 / COUNT(*), 2) AS out_of_hours_percentage
FROM access_logs;

-- B5b. Employees with most out-of-hours events
SELECT e.employee_name, COUNT(*) AS out_of_hours_events
FROM access_logs a
JOIN employees e ON e.employee_id = a.employee_id
WHERE DAYOFWEEK(a.access_timestamp) IN (1, 7)
   OR TIME(a.access_timestamp) < '08:00:00'
   OR TIME(a.access_timestamp) >= '18:00:00'
GROUP BY e.employee_id, e.employee_name
ORDER BY out_of_hours_events DESC;

-- B6. Access location distribution within each data classification
SELECT s.data_classification, a.access_location, COUNT(*) AS total_accesses,
       ROUND(COUNT(*) * 100.0 / (
           SELECT COUNT(*) FROM access_logs a2
           JOIN systems s2 ON s2.system_id = a2.system_id
           WHERE s2.data_classification = s.data_classification
       ), 2) AS percentage_within_classification
FROM access_logs a
JOIN systems s ON s.system_id = a.system_id
GROUP BY s.data_classification, a.access_location
ORDER BY s.data_classification, total_accesses DESC;

-- B7. Granted access to Confidential/Restricted systems owned by another department
SELECT e.employee_name, e.department AS employee_department,
       s.system_name, s.data_classification, s.owner_department,
       a.access_timestamp, a.access_location
FROM access_logs a
JOIN employees e ON e.employee_id = a.employee_id
JOIN systems s ON s.system_id = a.system_id
WHERE s.data_classification IN ('Confidential', 'Restricted')
  AND e.department <> s.owner_department
  AND a.access_result = 'Granted'
ORDER BY a.access_timestamp DESC;

/* ================================================================
   C. PRIVILEGE AND INSIDER RISK REVIEW
   ================================================================ */

-- C1. Above-clearance attempts, separated by granted/denied result
SELECT e.employee_name, e.clearance_level, s.system_name, s.data_classification,
       CASE s.data_classification
           WHEN 'Public' THEN 1 WHEN 'Internal' THEN 2
           WHEN 'Confidential' THEN 3 WHEN 'Restricted' THEN 4
       END AS system_level,
       a.access_result, COUNT(*) AS attempt_count
FROM access_logs a
JOIN employees e ON e.employee_id = a.employee_id
JOIN systems s ON s.system_id = a.system_id
WHERE CASE s.data_classification
          WHEN 'Public' THEN 1 WHEN 'Internal' THEN 2
          WHEN 'Confidential' THEN 3 WHEN 'Restricted' THEN 4
      END > e.clearance_level
GROUP BY e.employee_id, e.employee_name, e.clearance_level,
         s.system_id, s.system_name, s.data_classification,
         system_level, a.access_result
ORDER BY attempt_count DESC;

-- C2. Above-clearance attempts that were granted
SELECT e.employee_name, e.clearance_level, s.system_name, s.data_classification,
       a.access_timestamp, a.action_type, a.access_result
FROM access_logs a
JOIN employees e ON e.employee_id = a.employee_id
JOIN systems s ON s.system_id = a.system_id
WHERE CASE s.data_classification
          WHEN 'Public' THEN 1 WHEN 'Internal' THEN 2
          WHEN 'Confidential' THEN 3 WHEN 'Restricted' THEN 4
      END > e.clearance_level
  AND a.access_result = 'Granted'
ORDER BY a.access_timestamp DESC;

-- C3. Denied attempts by employee and system
SELECT e.employee_name, s.system_name, COUNT(*) AS denied_attempts
FROM access_logs a
JOIN employees e ON e.employee_id = a.employee_id
JOIN systems s ON s.system_id = a.system_id
WHERE a.access_result = 'Denied'
GROUP BY e.employee_id, e.employee_name, s.system_id, s.system_name
ORDER BY denied_attempts DESC;

-- C4. Activity after termination date (includes granted and denied events)
SELECT e.employee_name, e.termination_date, s.system_name,
       a.access_timestamp, a.action_type, a.records_accessed, a.access_result
FROM access_logs a
JOIN employees e ON e.employee_id = a.employee_id
JOIN systems s ON s.system_id = a.system_id
WHERE e.termination_date IS NOT NULL
  AND DATE(a.access_timestamp) > e.termination_date
ORDER BY a.access_timestamp DESC;

-- C5. Granted download/export events over 2x the employee's average event volume.
-- Threshold is an illustrative screening rule; explain/adjust it in your report.
WITH employee_average AS (
    SELECT employee_id, AVG(records_accessed) AS average_records
    FROM access_logs
    WHERE action_type IN ('Download', 'Export')
      AND access_result = 'Granted'
      AND records_accessed IS NOT NULL
    GROUP BY employee_id
)
SELECT e.employee_name, s.system_name, a.access_timestamp, a.action_type,
       a.records_accessed, ROUND(ea.average_records, 2) AS employee_average
FROM access_logs a
JOIN employees e ON e.employee_id = a.employee_id
JOIN systems s ON s.system_id = a.system_id
JOIN employee_average ea ON ea.employee_id = a.employee_id
WHERE a.action_type IN ('Download', 'Export')
  AND a.access_result = 'Granted'
  AND a.records_accessed > 2 * ea.average_records
ORDER BY a.records_accessed DESC;

-- C6. Example high-risk data movement rule: >=100 records from Confidential/Restricted.
-- Illustrative threshold; review possible legitimate business explanations.
SELECT e.employee_name, e.department, s.system_name, s.data_classification,
       a.access_timestamp, a.action_type, a.records_accessed, a.access_location
FROM access_logs a
JOIN employees e ON e.employee_id = a.employee_id
JOIN systems s ON s.system_id = a.system_id
WHERE a.action_type IN ('Download', 'Export')
  AND a.access_result = 'Granted'
  AND s.data_classification IN ('Confidential', 'Restricted')
  AND a.records_accessed >= 100
ORDER BY a.records_accessed DESC;

/* ================================================================
   D. PHISHING AND EMAIL SECURITY
   Confirm actual email_category and user_action values using A4.
   The following examples use categories Phishing/Malware and actions
   Clicked Link, Opened Attachment, Reported.
   ================================================================ */

-- D1a. Email counts and percentages by category
SELECT email_category, COUNT(*) AS total_emails,
       ROUND(COUNT(*) * 100.0 / (SELECT COUNT(*) FROM email_security_events), 2) AS percentage
FROM email_security_events
GROUP BY email_category
ORDER BY total_emails DESC;

-- D1b. Share of all emails classified as phishing or malware
SELECT COUNT(*) AS phishing_or_malware_emails,
       ROUND(COUNT(*) * 100.0 / (SELECT COUNT(*) FROM email_security_events), 2) AS percentage
FROM email_security_events
WHERE email_category IN ('Phishing', 'Malware');

-- D2a. Overall malicious-email interaction rate (click or open)
SELECT COUNT(*) AS total_malicious_emails,
       SUM(CASE WHEN user_action IN ('Clicked Link', 'Opened Attachment') THEN 1 ELSE 0 END) AS interacted_emails,
       ROUND(SUM(CASE WHEN user_action IN ('Clicked Link', 'Opened Attachment') THEN 1 ELSE 0 END)
             * 100.0 / COUNT(*), 2) AS interaction_rate
FROM email_security_events
WHERE email_category IN ('Phishing', 'Malware');

-- D2b. Malicious-email interaction rate by department
SELECT e.department, COUNT(*) AS total_malicious_emails,
       SUM(CASE WHEN es.user_action IN ('Clicked Link', 'Opened Attachment') THEN 1 ELSE 0 END) AS interacted_emails,
       ROUND(SUM(CASE WHEN es.user_action IN ('Clicked Link', 'Opened Attachment') THEN 1 ELSE 0 END)
             * 100.0 / COUNT(*), 2) AS interaction_rate
FROM email_security_events es
JOIN employees e ON e.employee_id = es.employee_id
WHERE es.email_category IN ('Phishing', 'Malware')
GROUP BY e.department
ORDER BY interaction_rate DESC;

-- D3. Malicious-email report rate by department
SELECT e.department, COUNT(*) AS total_malicious_emails,
       SUM(CASE WHEN es.user_action = 'Reported' THEN 1 ELSE 0 END) AS reported_emails,
       ROUND(SUM(CASE WHEN es.user_action = 'Reported' THEN 1 ELSE 0 END)
             * 100.0 / COUNT(*), 2) AS report_rate
FROM email_security_events es
JOIN employees e ON e.employee_id = es.employee_id
WHERE es.email_category IN ('Phishing', 'Malware')
GROUP BY e.department
ORDER BY report_rate DESC;

-- D4. Employees who interacted with malicious emails more than once
SELECT e.employee_name, e.department, COUNT(*) AS malicious_email_interactions
FROM email_security_events es
JOIN employees e ON e.employee_id = es.employee_id
WHERE es.email_category IN ('Phishing', 'Malware')
  AND es.user_action IN ('Clicked Link', 'Opened Attachment')
GROUP BY e.employee_id, e.employee_name, e.department
HAVING COUNT(*) > 1
ORDER BY malicious_email_interactions DESC;

-- D5a. Sender domains with highest malicious-email interaction rate
SELECT sender_domain, COUNT(*) AS malicious_emails,
       SUM(CASE WHEN user_action IN ('Clicked Link', 'Opened Attachment') THEN 1 ELSE 0 END) AS interactions,
       ROUND(SUM(CASE WHEN user_action IN ('Clicked Link', 'Opened Attachment') THEN 1 ELSE 0 END)
             * 100.0 / COUNT(*), 2) AS interaction_rate
FROM email_security_events
WHERE email_category IN ('Phishing', 'Malware')
GROUP BY sender_domain
ORDER BY interaction_rate DESC, interactions DESC;

-- D5b. Subject themes with highest malicious-email interaction rate
SELECT subject_theme, COUNT(*) AS malicious_emails,
       SUM(CASE WHEN user_action IN ('Clicked Link', 'Opened Attachment') THEN 1 ELSE 0 END) AS interactions,
       ROUND(SUM(CASE WHEN user_action IN ('Clicked Link', 'Opened Attachment') THEN 1 ELSE 0 END)
             * 100.0 / COUNT(*), 2) AS interaction_rate
FROM email_security_events
WHERE email_category IN ('Phishing', 'Malware')
GROUP BY subject_theme
ORDER BY interaction_rate DESC, interactions DESC;

-- D6. Average time from receipt to reported vs clicked/opened action, in minutes
SELECT CASE
           WHEN user_action = 'Reported' THEN 'Reported'
           WHEN user_action IN ('Clicked Link', 'Opened Attachment') THEN 'Clicked or opened'
       END AS response_type,
       COUNT(*) AS email_count,
       ROUND(AVG(TIMESTAMPDIFF(MINUTE, received_timestamp, action_timestamp)), 2) AS average_minutes_to_action,
       MIN(TIMESTAMPDIFF(MINUTE, received_timestamp, action_timestamp)) AS fastest_minutes,
       MAX(TIMESTAMPDIFF(MINUTE, received_timestamp, action_timestamp)) AS slowest_minutes
FROM email_security_events
WHERE email_category IN ('Phishing', 'Malware')
  AND user_action IN ('Reported', 'Clicked Link', 'Opened Attachment')
  AND received_timestamp IS NOT NULL AND action_timestamp IS NOT NULL
  AND action_timestamp >= received_timestamp
GROUP BY response_type;

/* ================================================================
   E. INCIDENT RESPONSE PERFORMANCE
   ================================================================ */

-- E1. Incident counts by type and severity
SELECT incident_type, severity, COUNT(*) AS total_incidents
FROM incidents
GROUP BY incident_type, severity
ORDER BY incident_type, total_incidents DESC;

-- E2a. Counts of Open and In Progress incidents
SELECT incident_status, COUNT(*) AS total_incidents
FROM incidents
WHERE incident_status IN ('Open', 'In Progress')
GROUP BY incident_status;

-- E2b. Open/In Progress Critical and High incidents
SELECT i.incident_id, e.employee_name, s.system_name, i.incident_type,
       i.severity, i.incident_status, i.reported_timestamp
FROM incidents i
LEFT JOIN employees e ON e.employee_id = i.employee_id
LEFT JOIN systems s ON s.system_id = i.system_id
WHERE i.severity IN ('Critical', 'High')
  AND i.incident_status IN ('Open', 'In Progress')
ORDER BY CASE i.severity WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 END,
         i.reported_timestamp;

-- E3. Closed incident resolution time by severity (hours)
SELECT severity, COUNT(*) AS closed_incidents,
       ROUND(AVG(TIMESTAMPDIFF(HOUR, reported_timestamp, closed_timestamp)), 2) AS average_hours_to_close,
       MIN(TIMESTAMPDIFF(HOUR, reported_timestamp, closed_timestamp)) AS fastest_hours_to_close,
       MAX(TIMESTAMPDIFF(HOUR, reported_timestamp, closed_timestamp)) AS slowest_hours_to_close
FROM incidents
WHERE incident_status = 'Closed'
  AND reported_timestamp IS NOT NULL AND closed_timestamp IS NOT NULL
  AND closed_timestamp >= reported_timestamp
GROUP BY severity
ORDER BY severity;

-- E4. SLA breaches; open/in-progress incidents measured to 2026-08-31 00:00:00
SELECT incident_id, incident_type, severity, incident_status,
       reported_timestamp, closed_timestamp,
       CASE severity WHEN 'Critical' THEN 24 WHEN 'High' THEN 72
                     WHEN 'Medium' THEN 120 WHEN 'Low' THEN 240 END AS sla_hours,
       ROUND(TIMESTAMPDIFF(MINUTE, reported_timestamp,
             CASE WHEN incident_status = 'Closed' THEN closed_timestamp
                  ELSE '2026-08-31 00:00:00' END) / 60.0, 2) AS elapsed_hours
FROM incidents
WHERE reported_timestamp IS NOT NULL
  AND ((incident_status = 'Closed' AND closed_timestamp IS NOT NULL
        AND closed_timestamp >= reported_timestamp)
       OR incident_status IN ('Open', 'In Progress'))
  AND TIMESTAMPDIFF(MINUTE, reported_timestamp,
        CASE WHEN incident_status = 'Closed' THEN closed_timestamp
             ELSE '2026-08-31 00:00:00' END)
      > CASE severity WHEN 'Critical' THEN 24 * 60 WHEN 'High' THEN 72 * 60
                      WHEN 'Medium' THEN 120 * 60 WHEN 'Low' THEN 240 * 60 END
ORDER BY elapsed_hours DESC;

-- E5. Approximate time from first matching access behaviour to incident report.
-- Uses incident_type keywords; validate wording and interpret as candidate links, not confirmed causation.
SELECT i.incident_id, i.incident_type, i.employee_id, i.system_id,
       MIN(a.access_timestamp) AS first_related_access,
       i.reported_timestamp,
       TIMESTAMPDIFF(MINUTE, MIN(a.access_timestamp), i.reported_timestamp) AS minutes_until_reported
FROM incidents i
JOIN access_logs a ON a.employee_id = i.employee_id
                  AND (i.system_id IS NULL OR a.system_id = i.system_id)
WHERE i.reported_timestamp IS NOT NULL
  AND a.access_timestamp <= i.reported_timestamp
  AND (LOWER(i.incident_type) LIKE '%terminat%'
       OR LOWER(i.incident_type) LIKE '%export%'
       OR LOWER(i.incident_type) LIKE '%bulk%'
       OR LOWER(i.incident_type) LIKE '%clearance%'
       OR LOWER(i.incident_type) LIKE '%access%')
GROUP BY i.incident_id, i.incident_type, i.employee_id, i.system_id, i.reported_timestamp
ORDER BY minutes_until_reported DESC;

-- E6a. Incidents by employee
SELECT e.employee_name, e.department, COUNT(*) AS total_incidents
FROM incidents i
JOIN employees e ON e.employee_id = i.employee_id
GROUP BY e.employee_id, e.employee_name, e.department
ORDER BY total_incidents DESC;

-- E6b. Incidents by department
SELECT e.department, COUNT(*) AS total_incidents
FROM incidents i
JOIN employees e ON e.employee_id = i.employee_id
GROUP BY e.department
ORDER BY total_incidents DESC;

/* ================================================================
   F. ADVANCED SQL ANALYSIS (MySQL 8.0+)
   ================================================================ */

-- F1. Rank employees within department by granted download/export record volume
WITH employee_moved AS (
    SELECT e.employee_id, e.employee_name, e.department,
           COALESCE(SUM(a.records_accessed), 0) AS records_moved
    FROM employees e
    LEFT JOIN access_logs a
      ON a.employee_id = e.employee_id
     AND a.action_type IN ('Download', 'Export')
     AND a.access_result = 'Granted'
    GROUP BY e.employee_id, e.employee_name, e.department
)
SELECT employee_id, employee_name, department, records_moved,
       DENSE_RANK() OVER (PARTITION BY department ORDER BY records_moved DESC) AS department_rank
FROM employee_moved
ORDER BY department, department_rank;

-- F2. Weekly access volume and records moved, compared with previous week
WITH weekly AS (
    SELECT YEARWEEK(access_timestamp, 3) AS year_week,
           MIN(DATE(access_timestamp)) AS week_start_date,
           COUNT(*) AS access_events,
           SUM(CASE WHEN action_type IN ('Download', 'Export')
                     AND access_result = 'Granted'
                    THEN COALESCE(records_accessed, 0) ELSE 0 END) AS records_moved
    FROM access_logs
    GROUP BY YEARWEEK(access_timestamp, 3)
)
SELECT year_week, week_start_date, access_events, records_moved,
       LAG(access_events) OVER (ORDER BY year_week) AS previous_week_access_events,
       access_events - LAG(access_events) OVER (ORDER BY year_week) AS change_in_access_events,
       LAG(records_moved) OVER (ORDER BY year_week) AS previous_week_records_moved,
       records_moved - LAG(records_moved) OVER (ORDER BY year_week) AS change_in_records_moved
FROM weekly
ORDER BY year_week;

-- F3. Daily running total of granted exported records across the data period
WITH daily_exports AS (
    SELECT DATE(access_timestamp) AS access_day,
           SUM(COALESCE(records_accessed, 0)) AS records_exported
    FROM access_log
    WHERE action_type = 'Export' AND access_result = 'Granted'
    GROUP BY DATE(access_timestamp)
)
SELECT access_day, records_exported,
       SUM(records_exported) OVER (ORDER BY access_day
           ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) AS running_total,
       records_exported - LAG(records_exported) OVER (ORDER BY access_day) AS change_from_previous_day
FROM daily_exports
ORDER BY access_day;

-- F4. Department malicious-email click/interaction rate vs company-wide rate
WITH company_rate AS (
    SELECT 100.0 * SUM(CASE WHEN user_action IN ('Clicked Link', 'Opened Attachment')
                            THEN 1 ELSE 0 END) / NULLIF(COUNT(*), 0) AS company_interaction_rate
    FROM email_security_events
    WHERE email_category IN ('Phishing', 'Malware')
), department_rates AS (
    SELECT e.department, COUNT(*) AS malicious_emails,
           SUM(CASE WHEN es.user_action IN ('Clicked Link', 'Opened Attachment')
                    THEN 1 ELSE 0 END) AS interactions,
           100.0 * SUM(CASE WHEN es.user_action IN ('Clicked Link', 'Opened Attachment')
                             THEN 1 ELSE 0 END) / NULLIF(COUNT(*), 0) AS department_interaction_rate
    FROM email_security_events es
    JOIN employees e ON e.employee_id = es.employee_id
    WHERE es.email_category IN ('Phishing', 'Malware')
    GROUP BY e.department
)
SELECT d.department, d.malicious_emails, d.interactions,
       ROUND(d.department_interaction_rate, 2) AS department_interaction_rate,
       ROUND(c.company_interaction_rate, 2) AS company_interaction_rate,
       ROUND(d.department_interaction_rate - c.company_interaction_rate, 2) AS difference_percentage_points
FROM department_rates d
CROSS JOIN company_rate c
ORDER BY difference_percentage_points DESC;

-- F5. Illustrative employee risk score (0-100) using indicators from access, email and incidents.
-- Weights: 40% above-clearance granted access, 30% malicious-email interaction,
-- 30% involvement in Critical/High incidents. This is a prioritisation aid, not proof of misconduct.
WITH access_indicator AS (
    SELECT e.employee_id,
           MAX(CASE WHEN a.access_result = 'Granted'
                     AND CASE s.data_classification
                           WHEN 'Public' THEN 1 WHEN 'Internal' THEN 2
                           WHEN 'Confidential' THEN 3 WHEN 'Restricted' THEN 4
                         END > e.clearance_level
                    THEN 1 ELSE 0 END) AS above_clearance_granted
    FROM employees e
    LEFT JOIN access_logs a ON a.employee_id = e.employee_id
    LEFT JOIN systems s ON s.system_id = a.system_id
    GROUP BY e.employee_id
), email_indicator AS (
    SELECT e.employee_id,
           MAX(CASE WHEN es.email_category IN ('Phishing', 'Malware')
                     AND es.user_action IN ('Clicked Link', 'Opened Attachment')
                    THEN 1 ELSE 0 END) AS malicious_email_interaction
    FROM employees e
    LEFT JOIN email_security_events es ON es.employee_id = e.employee_id
    GROUP BY e.employee_id
), incident_indicator AS (
    SELECT e.employee_id,
           MAX(CASE WHEN i.severity IN ('Critical', 'High') THEN 1 ELSE 0 END) AS critical_high_incident
    FROM employees e
    LEFT JOIN incidents i ON i.employee_id = e.employee_id
    GROUP BY e.employee_id
)
SELECT e.employee_id, e.employee_name, e.department,
       ai.above_clearance_granted, ei.malicious_email_interaction,
       ii.critical_high_incident,
       (40 * ai.above_clearance_granted
        + 30 * ei.malicious_email_interaction
        + 30 * ii.critical_high_incident) AS risk_score
FROM employees e
JOIN access_indicator ai ON ai.employee_id = e.employee_id
JOIN email_indicator ei ON ei.employee_id = e.employee_id
JOIN incident_indicator ii ON ii.employee_id = e.employee_id
ORDER BY risk_score DESC, e.department, e.employee_name;

-- F6. Reusable employee security summary view.
-- If the view already exists, DROP VIEW is commented out to avoid accidental replacement.
-- Uncomment the next line only if you intentionally want to replace the existing view.
-- DROP VIEW IF EXISTS vw_employee_security_summary;
CREATE VIEW vw_employee_security_summary AS
SELECT e.employee_id, e.employee_name, e.department, e.job_role,
       e.clearance_level, e.employment_status,
       COALESCE(al.total_access_events, 0) AS total_access_events,
       COALESCE(al.denied_access_events, 0) AS denied_access_events,
       COALESCE(al.granted_download_export_records, 0) AS granted_download_export_records,
       COALESCE(em.malicious_email_interactions, 0) AS malicious_email_interactions,
       COALESCE(inc.total_incidents, 0) AS total_incidents,
       COALESCE(inc.critical_high_incidents, 0) AS critical_high_incidents
FROM employees e
LEFT JOIN (
    SELECT employee_id,
           COUNT(*) AS total_access_events,
           SUM(CASE WHEN access_result = 'Denied' THEN 1 ELSE 0 END) AS denied_access_events,
           SUM(CASE WHEN action_type IN ('Download', 'Export') AND access_result = 'Granted'
                    THEN COALESCE(records_accessed, 0) ELSE 0 END) AS granted_download_export_records
    FROM access_logs
    GROUP BY employee_id
) al ON al.employee_id = e.employee_id
LEFT JOIN (
    SELECT employee_id,
           SUM(CASE WHEN email_category IN ('Phishing', 'Malware')
                     AND user_action IN ('Clicked Link', 'Opened Attachment')
                    THEN 1 ELSE 0 END) AS malicious_email_interactions
    FROM email_security_events
    GROUP BY employee_id
) em ON em.employee_id = e.employee_id
LEFT JOIN (
    SELECT employee_id, COUNT(*) AS total_incidents,
           SUM(CASE WHEN severity IN ('Critical', 'High') THEN 1 ELSE 0 END) AS critical_high_incidents
    FROM incidents
    GROUP BY employee_id
) inc ON inc.employee_id = e.employee_id;

-- Example: query the view
SELECT * FROM vw_employee_security_summary ORDER BY total_incidents DESC;

-- F7. Prioritisation list of employees/systems/processes for review.
-- This surfaces indicators for human review; it does not assert wrongdoing.
SELECT 'Above-clearance granted access' AS review_reason,
       e.employee_name AS subject, s.system_name AS related_system,
       a.access_timestamp AS event_time, a.access_result AS event_result
FROM access_logs a
JOIN employees e ON e.employee_id = a.employee_id
JOIN systems s ON s.system_id = a.system_id
WHERE a.access_result = 'Granted'
  AND CASE s.data_classification
          WHEN 'Public' THEN 1 WHEN 'Internal' THEN 2
          WHEN 'Confidential' THEN 3 WHEN 'Restricted' THEN 4
      END > e.clearance_level
UNION ALL
SELECT 'Post-termination access', e.employee_name, s.system_name,
       a.access_timestamp, a.access_result
FROM access_logs a
JOIN employees e ON e.employee_id = a.employee_id
JOIN systems s ON s.system_id = a.system_id
WHERE e.termination_date IS NOT NULL
  AND DATE(a.access_timestamp) > e.termination_date
UNION ALL
SELECT 'High-volume sensitive download/export', e.employee_name, s.system_name,
       a.access_timestamp, a.access_result
FROM access_logs a
JOIN employees e ON e.employee_id = a.employee_id
JOIN systems s ON s.system_id = a.system_id
WHERE a.action_type IN ('Download', 'Export')
  AND a.access_result = 'Granted'
  AND s.data_classification IN ('Confidential', 'Restricted')
  AND a.records_accessed >= 100
ORDER BY event_time DESC;
