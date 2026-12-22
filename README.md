# Brightwave Logistics | Insider Risk, Data Access and Phishing Response Investigation

> A SQL investigation using MySQL on a logistics company dataset provided by Tech Studio Academy for intensive practical project.

**Author:** Ngukor Ifeoma Rita

## Business problem
Brightwave Logistics, a fictional logistics company, needs to understand how its staff access sensitive data, how they respond to phishing emails, and how quickly security incidents are handled. This project uses SQL to investigate those three areas and point to where the company's risk sits.

## Data
Five tables in MySQL:

| Table | Records | What it holds |
|---|---|---|
| employees | 19 | Staff, department, role, clearance level, employment status |
| systems | 10 | Company systems and their data classification |
| access_logs | 252 | Who accessed which system, when, what they did and the result |
| email_security_events | 119 | Emails received, their category and what each user did |
| incidents | 20 | Security incidents, severity, status and timestamps |

The data was provided as part of a practical internship at Tech Studio Academy. It is fictional and is not included in this repository.

## Approach
The script `brightwave_sql_analysis.sql` is organised into six sections. Each query is labelled with the project question it answers.

| Section | Focus | Examples |
|---|---|---|
| A | Data quality and exploration | Row counts, duplicates, missing values, invalid clearance levels, timestamps in the wrong order |
| B | Data access activity | Granted vs denied access, most-accessed systems, records downloaded or exported, out-of-hours activity |
| C | Privilege and insider risk | Access above an employee's clearance, activity after termination, unusually large downloads |
| D | Phishing and email security | Click and report rates by department, repeat clickers, risky sender domains and subjects |
| E | Incident response | Open critical incidents, time to close by severity, SLA breaches |
| F | Advanced analysis | Window functions, weekly trends, running totals, an employee risk score and a reusable summary view |

## SQL skills used
Joins, subqueries, CTEs, window functions (`DENSE_RANK`, `LAG`, running totals), `CASE` logic, date and time functions, `NULLIF`, `HAVING`, and a `CREATE VIEW`.

## Key findings
- [Finding 1: from query C2 or C4]
- [Finding 2: from query C6 or C5]
- [Finding 3: from query D2b or D3]
- [Finding 4: from query E2b or E4]
- [Finding 5: from query F5]

## Recommendations
1. [Recommendation based on your access findings]
2. [Recommendation based on your phishing findings]
3. [Recommendation based on your incident response findings]

## Notes and limitations
- Thresholds such as 100 records (C6), 2x the employee average (C5) and the risk-score weights (F5) are screening rules I chose. They show where to look first and are not proof of misconduct.
- Open incidents are measured up to 31 August 2026 (E4).

## Sample results
![Table counts](images/a1-table-counts.png)
![access location distribution](images/B6-access-location-distribution-within-each-data-classification.png)


## How to run
1. Load the five tables into a MySQL 8.0+ database.
2. Open `brightwave_sql_analysis.sql` in MySQL Workbench.
3. Run it section by section.
