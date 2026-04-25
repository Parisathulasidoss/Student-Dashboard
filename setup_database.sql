-- Rural Banking Security Framework Database Setup
-- Complete database reconstruction script

-- Drop database if exists and recreate
DROP DATABASE IF EXISTS rural_banking;
CREATE DATABASE rural_banking;
USE rural_banking;

-- Drop all tables in correct order (respecting foreign keys)
DROP TABLE IF EXISTS transaction_limits;
DROP TABLE IF EXISTS notification_logs;
DROP TABLE IF EXISTS security_events;
DROP TABLE IF EXISTS suspicious_transactions;
DROP TABLE IF EXISTS transactions;
DROP TABLE IF EXISTS user_sessions;
DROP TABLE IF EXISTS trusted_devices;
DROP TABLE IF EXISTS otp_verifications;
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS fraud_patterns;
DROP TABLE IF EXISTS system_config;

-- Create tables in proper dependency order
CREATE DATABASE IF NOT EXISTS rural_banking;
USE rural_banking;

-- Users table - stores user account information
CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    phone VARCHAR(15) UNIQUE NOT NULL,
    pin_hash VARCHAR(255) NOT NULL,
    balance DECIMAL(10,2) DEFAULT 1000.00,
    is_active BOOLEAN DEFAULT TRUE,
    failed_login_attempts INT DEFAULT 0,
    last_login TIMESTAMP NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_phone (phone),
    INDEX idx_created_at (created_at)
);

-- Transaction limits table - defines transaction limits per user (must exist before procedures)
CREATE TABLE IF NOT EXISTS transaction_limits (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    daily_limit DECIMAL(10,2) DEFAULT 10000.00,
    monthly_limit DECIMAL(10,2) DEFAULT 50000.00,
    per_transaction_limit DECIMAL(10,2) DEFAULT 5000.00,
    daily_count_limit INT DEFAULT 10,
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_user (user_id),
    UNIQUE KEY unique_user_limit (user_id)
);

-- Transactions table - stores all transaction records
CREATE TABLE IF NOT EXISTS transactions (
    id INT AUTO_INCREMENT PRIMARY KEY,
    sender_id INT NOT NULL,
    recipient_id INT NULL,
    amount DECIMAL(10,2) NOT NULL,
    transaction_type ENUM('transfer', 'withdrawal', 'deposit', 'bill_payment') DEFAULT 'transfer',
    description TEXT NULL,
    fraud_score DECIMAL(3,2) DEFAULT 0.00,
    risk_factors JSON NULL,
    status ENUM('pending', 'completed', 'failed', 'blocked', 'reversed') DEFAULT 'pending',
    transaction_hash VARCHAR(255) NULL,
    ip_address VARCHAR(45) NULL,
    device_info TEXT NULL,
    location_data JSON NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    completed_at TIMESTAMP NULL,
    FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (recipient_id) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_sender (sender_id),
    INDEX idx_recipient (recipient_id),
    INDEX idx_created_at (created_at),
    INDEX idx_status (status),
    INDEX idx_fraud_score (fraud_score)
);

-- Suspicious transactions table - logs flagged transactions
CREATE TABLE IF NOT EXISTS suspicious_transactions (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    transaction_id INT NULL,
    amount DECIMAL(10,2) NOT NULL,
    fraud_score DECIMAL(3,2) NOT NULL,
    risk_factors JSON NULL,
    flagged_reason TEXT NOT NULL,
    investigation_status ENUM('pending', 'cleared', 'confirmed_fraud', 'account_blocked') DEFAULT 'pending',
    investigator_notes TEXT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    resolved_at TIMESTAMP NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (transaction_id) REFERENCES transactions(id) ON DELETE SET NULL,
    INDEX idx_user (user_id),
    INDEX idx_fraud_score (fraud_score),
    INDEX idx_status (investigation_status),
    INDEX idx_created_at (created_at)
);

-- Security events table - logs security-related events
CREATE TABLE IF NOT EXISTS security_events (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NULL,
    event_type ENUM('login_success', 'login_failed', 'pin_changed', 'suspicious_activity', 'account_locked', 'fraud_detected') NOT NULL,
    event_description TEXT NOT NULL,
    severity ENUM('low', 'medium', 'high', 'critical') DEFAULT 'medium',
    ip_address VARCHAR(45) NULL,
    user_agent TEXT NULL,
    metadata JSON NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_user (user_id),
    INDEX idx_event_type (event_type),
    INDEX idx_severity (severity),
    INDEX idx_created_at (created_at)
);

-- User sessions table - tracks active sessions for security
CREATE TABLE IF NOT EXISTS user_sessions (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    session_token VARCHAR(255) NOT NULL UNIQUE,
    ip_address VARCHAR(45) NULL,
    user_agent TEXT NULL,
    device_fingerprint VARCHAR(255) NULL,
    is_active BOOLEAN DEFAULT TRUE,
    expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_activity TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_user (user_id),
    INDEX idx_token (session_token),
    INDEX idx_expires (expires_at)
);

-- Trusted devices table - tracks trusted devices
CREATE TABLE IF NOT EXISTS trusted_devices (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    device_fingerprint VARCHAR(255) NOT NULL,
    device_name VARCHAR(255) NULL,
    device_type ENUM('mobile', 'tablet', 'desktop') DEFAULT 'mobile',
    is_trusted BOOLEAN DEFAULT FALSE,
    trust_score DECIMAL(3,2) DEFAULT 0.50,
    last_used TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_user (user_id),
    INDEX idx_fingerprint (device_fingerprint),
    INDEX idx_trusted (is_trusted)
);

-- OTP verification table - stores OTP for additional security
CREATE TABLE IF NOT EXISTS otp_verifications (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    phone VARCHAR(15) NOT NULL,
    otp_code VARCHAR(6) NOT NULL,
    purpose ENUM('login', 'transaction', 'pin_reset', 'registration') NOT NULL,
    is_used BOOLEAN DEFAULT FALSE,
    attempts_count INT DEFAULT 0,
    expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    verified_at TIMESTAMP NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_user (user_id),
    INDEX idx_phone (phone),
    INDEX idx_expires (expires_at)
);

-- Fraud patterns table - stores known fraud patterns for detection
CREATE TABLE IF NOT EXISTS fraud_patterns (
    id INT AUTO_INCREMENT PRIMARY KEY,
    pattern_name VARCHAR(255) NOT NULL,
    pattern_type ENUM('amount_velocity', 'time_pattern', 'location_anomaly', 'behavioral_change') NOT NULL,
    pattern_config JSON NOT NULL,
    severity_score DECIMAL(3,2) NOT NULL,
    is_active BOOLEAN DEFAULT TRUE,
    detection_count INT DEFAULT 0,
    last_detected TIMESTAMP NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_type (pattern_type),
    INDEX idx_active (is_active),
    INDEX idx_severity (severity_score)
);

-- Notification logs table - tracks all notifications sent
CREATE TABLE IF NOT EXISTS notification_logs (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    notification_type ENUM('sms', 'email', 'push', 'in_app') NOT NULL,
    purpose ENUM('otp', 'transaction_alert', 'security_alert', 'marketing') NOT NULL,
    recipient VARCHAR(255) NOT NULL,
    subject VARCHAR(255) NULL,
    message TEXT NOT NULL,
    status ENUM('pending', 'sent', 'delivered', 'failed', 'bounced') DEFAULT 'pending',
    external_id VARCHAR(255) NULL,
    delivery_attempts INT DEFAULT 0,
    sent_at TIMESTAMP NULL,
    delivered_at TIMESTAMP NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_user (user_id),
    INDEX idx_type (notification_type),
    INDEX idx_status (status),
    INDEX idx_created_at (created_at)
);

-- System configuration table - stores app configuration
CREATE TABLE IF NOT EXISTS system_config (
    id INT AUTO_INCREMENT PRIMARY KEY,
    config_key VARCHAR(255) NOT NULL UNIQUE,
    config_value TEXT NOT NULL,
    config_type ENUM('string', 'number', 'boolean', 'json') DEFAULT 'string',
    description TEXT NULL,
    is_sensitive BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_key (config_key)
);

-- Insert default system configuration
INSERT INTO system_config (config_key, config_value, config_type, description) VALUES
('fraud_threshold', '0.7', 'number', 'Fraud detection threshold (0-1)'),
('daily_transaction_limit', '10000', 'number', 'Default daily transaction limit'),
('max_failed_logins', '3', 'number', 'Maximum failed login attempts before lock'),
('session_timeout_hours', '24', 'number', 'Session timeout in hours'),
('otp_expiry_minutes', '5', 'number', 'OTP expiry time in minutes'),
('min_transaction_amount', '1', 'number', 'Minimum transaction amount'),
('max_transaction_amount', '50000', 'number', 'Maximum transaction amount per transaction'),
('fraud_detection_enabled', 'true', 'boolean', 'Enable fraud detection system'),
('sms_notifications_enabled', 'true', 'boolean', 'Enable SMS notifications'),
('maintenance_mode', 'false', 'boolean', 'System maintenance mode')
ON DUPLICATE KEY UPDATE updated_at = CURRENT_TIMESTAMP;

-- Insert default fraud patterns
INSERT INTO fraud_patterns (pattern_name, pattern_type, pattern_config, severity_score) VALUES
('High Amount Velocity', 'amount_velocity', '{"max_amount_per_hour": 25000, "max_transactions_per_hour": 5}', 0.8),
('Night Time Activity', 'time_pattern', '{"restricted_hours": [22, 23, 0, 1, 2, 3, 4, 5], "severity_multiplier": 1.5}', 0.6),
('Round Amount Pattern', 'behavioral_change', '{"round_amounts": [1000, 5000, 10000, 25000], "frequency_threshold": 3}', 0.4),
('Multiple Recipients', 'behavioral_change', '{"max_unique_recipients_per_day": 10, "suspicious_threshold": 15}', 0.7)
ON DUPLICATE KEY UPDATE updated_at = CURRENT_TIMESTAMP;

-- Create views for reporting and analytics
CREATE OR REPLACE VIEW transaction_summary AS
SELECT 
    DATE(created_at) as transaction_date,
    COUNT(*) as total_transactions,
    SUM(amount) as total_amount,
    AVG(amount) as avg_amount,
    COUNT(CASE WHEN fraud_score > 0.5 THEN 1 END) as high_risk_transactions,
    COUNT(CASE WHEN status = 'completed' THEN 1 END) as successful_transactions,
    COUNT(CASE WHEN status = 'blocked' THEN 1 END) as blocked_transactions
FROM transactions 
GROUP BY DATE(created_at)
ORDER BY transaction_date DESC;

CREATE OR REPLACE VIEW user_activity_summary AS
SELECT 
    u.id,
    u.name,
    u.phone,
    u.balance,
    COUNT(t.id) as total_transactions,
    SUM(CASE WHEN t.status = 'completed' THEN t.amount ELSE 0 END) as total_amount_transacted,
    MAX(t.created_at) as last_transaction_date,
    AVG(t.fraud_score) as avg_fraud_score,
    COUNT(st.id) as suspicious_transaction_count
FROM users u
LEFT JOIN transactions t ON u.id = t.sender_id
LEFT JOIN suspicious_transactions st ON u.id = st.user_id
GROUP BY u.id, u.name, u.phone, u.balance;

CREATE OR REPLACE VIEW fraud_detection_stats AS
SELECT 
    DATE(created_at) as detection_date,
    COUNT(*) as total_suspicious_transactions,
    AVG(fraud_score) as avg_fraud_score,
    COUNT(CASE WHEN investigation_status = 'confirmed_fraud' THEN 1 END) as confirmed_fraud_cases,
    COUNT(CASE WHEN investigation_status = 'cleared' THEN 1 END) as cleared_cases,
    COUNT(CASE WHEN investigation_status = 'pending' THEN 1 END) as pending_investigations
FROM suspicious_transactions
GROUP BY DATE(created_at)
ORDER BY detection_date DESC;

-- Ensure procedures are dropped before recreation
DROP PROCEDURE IF EXISTS ValidateTransaction;
DROP PROCEDURE IF EXISTS CalculateFraudScore;

DELIMITER //

-- Procedure to validate transaction
CREATE PROCEDURE ValidateTransaction(
    IN p_sender_id INT,
    IN p_amount DECIMAL(10,2),
    OUT p_is_valid BOOLEAN,
    OUT p_error_message VARCHAR(255)
)
BEGIN
    DECLARE v_balance DECIMAL(10,2);
    DECLARE v_daily_limit DECIMAL(10,2);
    DECLARE v_daily_spent DECIMAL(10,2);
    DECLARE v_failed_attempts INT;
    
    SET p_is_valid = TRUE;
    SET p_error_message = '';
    
    -- Check if user exists and is active
    SELECT balance, failed_login_attempts INTO v_balance, v_failed_attempts
    FROM users 
    WHERE id = p_sender_id AND is_active = TRUE;
    
    IF v_balance IS NULL THEN
        SET p_is_valid = FALSE;
        SET p_error_message = 'User not found or inactive';
    ELSEIF v_failed_attempts >= 3 THEN
        SET p_is_valid = FALSE;
        SET p_error_message = 'Account temporarily locked due to failed attempts';
    ELSEIF v_balance < p_amount THEN
        SET p_is_valid = FALSE;
        SET p_error_message = 'Insufficient balance';
    ELSE
        -- Check daily limits
        SELECT COALESCE(daily_limit, 10000) INTO v_daily_limit
        FROM transaction_limits 
        WHERE user_id = p_sender_id AND is_active = TRUE;
        
        -- Calculate daily spending
        SELECT COALESCE(SUM(amount), 0) INTO v_daily_spent
        FROM transactions 
        WHERE sender_id = p_sender_id 
        AND DATE(created_at) = CURDATE() 
        AND status = 'completed';
        
        IF (v_daily_spent + p_amount) > v_daily_limit THEN
            SET p_is_valid = FALSE;
            SET p_error_message = 'Daily transaction limit exceeded';
        END IF;
    END IF;
END //

-- Procedure to calculate fraud score
CREATE PROCEDURE CalculateFraudScore(
    IN p_user_id INT,
    IN p_amount DECIMAL(10,2),
    IN p_recipient_id INT,
    OUT p_fraud_score DECIMAL(3,2)
)
BEGIN
    DECLARE v_hour_count INT;
    DECLARE v_hour_amount DECIMAL(10,2);
    DECLARE v_avg_amount DECIMAL(10,2);
    DECLARE v_current_hour INT;
    DECLARE v_score DECIMAL(3,2);
    
    SET v_current_hour = HOUR(NOW());
    SET v_score = 0.0;
    
    -- Check hourly transaction velocity
    SELECT COUNT(*), COALESCE(SUM(amount), 0) INTO v_hour_count, v_hour_amount
    FROM transactions 
    WHERE sender_id = p_user_id 
    AND created_at >= DATE_SUB(NOW(), INTERVAL 1 HOUR)
    AND status = 'completed';
    
    -- High velocity check
    IF v_hour_count > 3 OR v_hour_amount > 15000 THEN
        SET v_score = v_score + 0.3;
    END IF;
    
    -- Night time check (10 PM to 6 AM)
    IF v_current_hour >= 22 OR v_current_hour <= 6 THEN
        SET v_score = v_score + 0.2;
    END IF;
    
    -- Amount anomaly check
    SELECT AVG(amount) INTO v_avg_amount
    FROM transactions 
    WHERE sender_id = p_user_id 
    AND status = 'completed'
    AND created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY);
    
    IF v_avg_amount IS NULL THEN
        SET v_avg_amount = 0;
    END IF;
    
    IF v_avg_amount > 0 AND p_amount > (v_avg_amount * 3) THEN
        SET v_score = v_score + 0.3;
    END IF;
    
    -- Round amount check
    IF p_amount IN (1000, 5000, 10000, 25000, 50000) THEN
        SET v_score = v_score + 0.1;
    END IF;
    
    -- New recipient check
    IF p_recipient_id IS NOT NULL THEN
        IF NOT EXISTS (
            SELECT 1 FROM transactions 
            WHERE sender_id = p_user_id 
            AND recipient_id = p_recipient_id 
            AND status = 'completed'
        ) THEN
            SET v_score = v_score + 0.15;
        END IF;
    END IF;
    
    -- Cap the score at 1.0
    SET p_fraud_score = LEAST(v_score, 1.0);
END //

DELIMITER ;

-- Ensure triggers are dropped before creation
DROP TRIGGER IF EXISTS tr_users_audit_insert;
DROP TRIGGER IF EXISTS tr_transactions_fraud_check;

DELIMITER //

-- Create triggers for audit logging
CREATE TRIGGER tr_users_audit_insert 
AFTER INSERT ON users
FOR EACH ROW
BEGIN
    INSERT INTO security_events (user_id, event_type, event_description, severity, metadata)
    VALUES (NEW.id, 'login_success', 'New user account created', 'low', JSON_OBJECT('phone', NEW.phone, 'name', NEW.name));
END //

CREATE TRIGGER tr_transactions_fraud_check
BEFORE INSERT ON transactions
FOR EACH ROW
BEGIN
    DECLARE v_fraud_score DECIMAL(3,2);
    
    CALL CalculateFraudScore(NEW.sender_id, NEW.amount, NEW.recipient_id, v_fraud_score);
    SET NEW.fraud_score = v_fraud_score;
    
    -- Auto-block high-risk transactions
    IF v_fraud_score > 0.8 THEN
        SET NEW.status = 'blocked';
        INSERT INTO suspicious_transactions (user_id, transaction_id, amount, fraud_score, flagged_reason)
        VALUES (NEW.sender_id, NULL, NEW.amount, v_fraud_score, 'High fraud score - automatically blocked');
    END IF;
END //

DELIMITER ;

-- Create indexes for performance optimization (safe recreation)
ALTER TABLE transactions ADD INDEX idx_transactions_sender_date (sender_id, created_at);
ALTER TABLE transactions ADD INDEX idx_transactions_fraud_score (fraud_score DESC);
ALTER TABLE suspicious_transactions ADD INDEX idx_suspicious_fraud_score (fraud_score DESC);
ALTER TABLE users ADD INDEX idx_users_phone_active (phone, is_active);
ALTER TABLE security_events ADD INDEX idx_security_events_user_type (user_id, event_type);

-- Sample data for testing (remove in production)
INSERT INTO users (name, phone, pin_hash, balance) VALUES
('Test User 1', '9876543210', SHA2('1234', 256), 5000.00),
('Test User 2', '9876543211', SHA2('1234', 256), 3000.00),
('Test User 3', '9876543212', SHA2('1234', 256), 7500.00)
ON DUPLICATE KEY UPDATE updated_at = CURRENT_TIMESTAMP;

-- Set default transaction limits for test users
INSERT INTO transaction_limits (user_id, daily_limit, monthly_limit, per_transaction_limit)
SELECT id, 10000.00, 50000.00, 5000.00 FROM users
ON DUPLICATE KEY UPDATE daily_limit = VALUES(daily_limit), monthly_limit = VALUES(monthly_limit), per_transaction_limit = VALUES(per_transaction_limit);

COMMIT;