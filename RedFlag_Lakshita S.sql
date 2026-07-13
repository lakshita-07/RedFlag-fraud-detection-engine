-- =====================================================================
-- PATTERN 1 : VELOCITY FRAUD
-- =====================================================================
-- FINDINGS
-- This query found 50 suspicious user-days where users made 30 or more
-- transactions in a single day. The highest number of transactions was
-- 60. Some examples are User 14569 on 2024-04-03 (60 transactions),
-- User 14556 on 2024-05-28 (60 transactions), and User 14559 on
-- 2024-06-04 (59 transactions). These users showed unusually high
-- transaction activity and may indicate velocity fraud.
-- =====================================================================

SELECT user_id,
DATE(txn_time) AS transaction_date,
COUNT(txn_id) AS total_transactions

FROM transactions
GROUP BY user_id, DATE(txn_time)
HAVING COUNT(txn_id) >= 30

ORDER BY total_transactions DESC;

-- =====================================================================
-- PATTERN 2 : ROUND AMOUNT CLUSTERING
-- =====================================================================
-- FINDINGS
-- This query found 25 suspicious users who made 15 or more transactions
-- with round amounts. The highest number of round-amount transactions
-- was 30. Some examples are User 14533 (30 transactions), User 14534
-- (30 transactions), and User 14535 (30 transactions). This pattern
-- may indicate money laundering or other suspicious transaction activity.
-- =====================================================================

SELECT user_id,COUNT(txn_id) AS round_amount_transactions
FROM transactions
WHERE amount IN (100,200,500,1000,2000,5000,10000)
GROUP BY user_id
HAVING COUNT(txn_id) >= 15

ORDER BY round_amount_transactions DESC;

-- =====================================================================
-- PATTERN 3 : CARD TESTING
-- =====================================================================
-- FINDINGS
-- This query found 20 suspicious user-days where users made 30 or more
-- transactions below ₹10 on a single day. The highest number of small
-- transactions was 60. Some examples are User 14569 on 2024-04-03
-- (60 transactions), User 14556 on 2024-05-28 (60 transactions), and
-- User 14564 on 2024-02-15 (59 transactions). This pattern may indicate
-- card testing using small-value transactions.
-- =====================================================================

SELECT user_id,DATE(txn_time) AS transaction_date,
COUNT(txn_id) AS small_transactions
FROM transactions
WHERE amount < 10
GROUP BY user_id,DATE(txn_time)
HAVING COUNT(txn_id) >= 30
ORDER BY small_transactions DESC;

-- =====================================================================
-- PATTERN 4 : FAILED THEN SUCCEEDED (ADVANCED)
-- =====================================================================
-- FINDINGS
-- This query found 25 suspicious users with 20 or more failed
-- transactions. The highest number of failed transactions was 35.
-- Some examples are User 14595 (35 failed transactions), User 14593
-- (34 failed transactions), and User 14576 (33 failed transactions).
-- A high number of failed transactions may indicate card testing or
-- repeated attempts to use invalid card details.
-- =====================================================================

SELECT t1.user_id,
COUNT(*) AS failed_success_pairs
FROM transactions t1

JOIN transactions t2
ON t1.user_id = t2.user_id
WHERE t1.status = 'FAILED'
  AND t2.status = 'SUCCESS'
  AND t1.amount = t2.amount
  AND t2.txn_time > t1.txn_time
  AND TIMESTAMPDIFF(MINUTE,t1.txn_time,t2.txn_time) <= 2

GROUP BY t1.user_id
HAVING COUNT(*) >= 20
ORDER BY failed_success_pairs DESC;

-- =====================================================================
-- PATTERN 5 : ODD HOUR CONCENTRATION
-- =====================================================================
-- FINDINGS
-- This query found 20 suspicious users who performed 80% or more of
-- their transactions between 2 AM and 5 AM. The highest odd-hour
-- transaction percentage was 94.23%. Some examples are User 14606
-- (49 out of 52 transactions, 94.23%), User 14609 (45 out of 48
-- transactions, 93.75%), and User 14608 (58 out of 63 transactions,
-- 92.06%). This pattern may indicate automated or unusual transaction
-- activity during odd hours.
-- ===================================================================== 

SELECT user_id,
COUNT(txn_id) AS total_transactions,
    SUM(
        CASE
            WHEN HOUR(txn_time) BETWEEN 2 AND 4 THEN 1
            ELSE 0
        END
    ) AS odd_hour_transactions,
    ROUND(
        (SUM(
            CASE
                WHEN HOUR(txn_time) BETWEEN 2 AND 4 THEN 1
                ELSE 0
            END
        ) * 100.0) / COUNT(txn_id),2
    ) AS odd_hour_percentage
FROM transactions
GROUP BY user_id
HAVING COUNT(txn_id) >= 30 AND
    (SUM(
        CASE
            WHEN HOUR(txn_time) BETWEEN 2 AND 4 THEN 1
            ELSE 0
        END
    ) * 100.0) / COUNT(txn_id) >= 80
ORDER BY odd_hour_percentage DESC,
total_transactions DESC;

-- =====================================================================
-- PATTERN 6 : MULE ACCOUNTS
-- =====================================================================
-- FINDINGS
-- This query found 30 suspicious users with 8 or more CREDIT
-- transactions. The highest number of CREDIT transactions was 15.
-- Some examples are User 14637 (15 CREDIT transactions), User 14643
-- (15 CREDIT transactions), and User 14640 (15 CREDIT transactions).
-- A high number of CREDIT transactions may indicate mule account
-- activity and should be checked further.
-- =====================================================================

SELECT t1.user_id,
COUNT(*) AS mule_patterns
FROM transactions t1
JOIN transactions t2
ON t1.user_id = t2.user_id
WHERE
    t1.txn_type = 'CREDIT'
    AND t2.txn_type = 'DEBIT'
    AND t2.txn_time > t1.txn_time
    AND TIMESTAMPDIFF(MINUTE, t1.txn_time, t2.txn_time) <= 30
    AND t2.amount >= (t1.amount * 0.70)

GROUP BY t1.user_id
HAVING COUNT(*) >= 5
ORDER BY mule_patterns DESC;

-- =====================================================================
-- PATTERN 7 : REFUND ABUSE
-- =====================================================================
-- FINDINGS
-- This query found 24 suspicious users with a refund ratio greater than
-- 40% and at least 20 total transactions. The highest refund ratio was
-- 64.10%. Some examples are User 14662 (25 refunds out of 39 transactions,
-- 64.10%), User 14670 (32 refunds out of 50 transactions, 64.00%), and
-- User 14665 (23 refunds out of 36 transactions, 63.89%). This pattern
-- may indicate refund abuse or repeated refund requests.
-- =====================================================================

SELECT user_id,
COUNT(*) AS total_transactions,
    SUM(
        CASE
            WHEN txn_type = 'REFUND' THEN 1
            ELSE 0
        END
    ) AS refund_transactions,
    ROUND(
        (SUM(
            CASE
                WHEN txn_type = 'REFUND' THEN 1
                ELSE 0
            END
        ) * 100.0) / COUNT(*),2
    ) AS refund_percentage
FROM transactions
GROUP BY user_id
HAVING COUNT(*) >= 20 AND
    (SUM(
        CASE
            WHEN txn_type = 'REFUND' THEN 1
            ELSE 0
        END
    ) * 100.0) / COUNT(*) > 40
ORDER BY refund_percentage DESC,
refund_transactions DESC;

-- =====================================================================
-- PATTERN 8 : MERCHANT COLLUSION
-- =====================================================================
-- FINDINGS
-- This query found 15 suspicious merchants where more than 60% of the
-- total transaction amount came from their top five users. The highest
-- contribution was 99.91%. Some examples are Merchant 12 (99.91%),
-- Merchant 8 (99.87%), and Merchant 13 (99.85%). This pattern may
-- indicate possible merchant collusion or unusually concentrated
-- transaction activity.
-- =====================================================================

WITH user_totals AS (
SELECT merchant_id, user_id,
SUM(amount) AS user_amount
FROM transactions
    GROUP BY merchant_id, user_id
),
ranked_users AS (
SELECT merchant_id,user_id, user_amount,

        ROW_NUMBER() OVER(
            PARTITION BY merchant_id
            ORDER BY user_amount DESC
        ) AS rn
    FROM user_totals
),
merchant_totals AS (
SELECT merchant_id,
SUM(amount) AS merchant_amount
FROM transactions
GROUP BY merchant_id
)
SELECT r.merchant_id,
SUM(r.user_amount) AS top5_amount,m.merchant_amount,
    ROUND(
        (SUM(r.user_amount) * 100.0) /
        m.merchant_amount,2
    ) AS top5_percentage
FROM ranked_users r
JOIN merchant_totals m
ON r.merchant_id = m.merchant_id
WHERE r.rn <= 5
GROUP BY r.merchant_id,m.merchant_amount
HAVING
    (SUM(r.user_amount) * 100.0) /
    m.merchant_amount > 60

ORDER BY top5_percentage DESC;

-- =====================================================================
-- PATTERN 9 : JUST UNDER THRESHOLD
-- =====================================================================
-- FINDINGS
-- This query found 20 suspicious users who made 10 or more transactions
-- of exactly ₹9,999. The highest number of such transactions was 25.
-- Some examples are User 14680 (25 transactions), User 14690
-- (25 transactions), and User 14693 (22 transactions). This pattern
-- may indicate an attempt to keep transaction amounts just below the
-- reporting threshold.
-- =====================================================================

SELECT user_id,
COUNT(txn_id) AS suspicious_transactions
FROM transactions
WHERE amount = 9999
GROUP BY user_id
HAVING COUNT(txn_id) >= 10
ORDER BY suspicious_transactions DESC;

-- =====================================================================
-- PATTERN 10 : DORMANT THEN ACTIVE
-- =====================================================================
-- FINDINGS
-- This query found 160 users whose accounts became active again after
-- being inactive for 90 or more days. The longest inactive period was
-- 165 days. Some examples are User 14708 (165 days), User 14719
-- (152 days), and User 14707 (149 days). This pattern may indicate
-- dormant account reactivation and should be checked further.
-- =====================================================================

WITH transaction_history AS (
SELECT user_id,txn_time,
        LAG(txn_time) OVER(
            PARTITION BY user_id
            ORDER BY txn_time
        ) AS previous_transaction
    FROM transactions
)
SELECT user_id,previous_transaction,txn_time,
    TIMESTAMPDIFF(
        DAY,
        previous_transaction,
        txn_time
    ) AS inactive_days
FROM transaction_history
WHERE previous_transaction IS NOT NULL
    AND TIMESTAMPDIFF(
            DAY,
            previous_transaction,
            txn_time
        ) >= 90
ORDER BY inactive_days DESC;

-- =====================================================================
-- PATTERN 11 : VELOCITY SPIKE
-- Finds users whose highest monthly transaction count
-- is at least 5 times their average monthly transaction count.
-- =====================================================================

WITH monthly_transactions AS (
SELECT user_id,DATE_FORMAT(txn_time, '%Y-%m') AS month,
COUNT(*) AS monthly_count
FROM transactions
GROUP BY user_id,DATE_FORMAT(txn_time, '%Y-%m')
),
user_summary AS (
SELECT user_id,
MAX(monthly_count) AS peak_month_transactions,
AVG(monthly_count) AS average_month_transactions
FROM monthly_transactions
GROUP BY user_id
)
SELECT user_id,peak_month_transactions,
ROUND(average_month_transactions,2) AS average_month_transactions
FROM user_summary
WHERE peak_month_transactions >= average_month_transactions * 5
ORDER BY peak_month_transactions DESC;

-- =====================================================================
-- PATTERN 12 : GEOGRAPHIC IMPOSSIBILITY
-- =====================================================================
-- FINDINGS
-- This query found 90 suspicious transaction pairs from different cities
-- within 60 minutes. The shortest gap was 1 minute. Examples include
-- User 14750 (Visakhapatnam to Delhi), User 14745 (Surat to
-- Thiruvananthapuram), and User 14749 (Indore to Coimbatore). These
-- cases may indicate impossible travel or account takeover.
-- =====================================================================

WITH transaction_history AS (
SELECT user_id,txn_time,city,
        LAG(city) OVER(
            PARTITION BY user_id
            ORDER BY txn_time
        ) AS previous_city,

        LAG(txn_time) OVER(
            PARTITION BY user_id
            ORDER BY txn_time
        ) AS previous_time
FROM transactions
)
SELECT user_id,previous_city,city AS current_city,
previous_time,txn_time AS current_txn_time,

    TIMESTAMPDIFF(
        MINUTE,previous_time,
        txn_time
    ) AS minutes_difference
FROM transaction_history
WHERE previous_city IS NOT NULL
AND previous_city <> city
AND TIMESTAMPDIFF(
        MINUTE,
        previous_time,
        txn_time
    ) <=60
ORDER BY minutes_difference;