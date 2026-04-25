// Setup database script
require('dotenv').config();
const mysql = require('mysql2/promise');

const dbConfig = {
    host: 'localhost',
    user: 'root',
    password: process.env.DB_PASSWORD || '',
};

async function setupDatabase() {
    let connection;
    try {
        // Create initial connection
        connection = await mysql.createConnection(dbConfig);
        
        // Create database
        await connection.query('CREATE DATABASE IF NOT EXISTS rural_banking');
        console.log('Database created successfully');
        
        // Use the database
        await connection.query('USE rural_banking');
        
        // Create required tables
        await connection.query(`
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
            )
        `);

        await connection.query(`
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
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                completed_at TIMESTAMP NULL,
                FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE CASCADE,
                FOREIGN KEY (recipient_id) REFERENCES users(id) ON DELETE SET NULL,
                INDEX idx_sender (sender_id),
                INDEX idx_created_at (created_at)
            )
        `);

        await connection.query(`
            CREATE TABLE IF NOT EXISTS security_events (
                id INT AUTO_INCREMENT PRIMARY KEY,
                user_id INT NULL,
                event_type ENUM('login_success', 'login_failed', 'pin_changed', 'suspicious_activity', 'account_locked', 'fraud_detected') NOT NULL,
                severity ENUM('low', 'medium', 'high', 'critical') DEFAULT 'medium',
                description TEXT NOT NULL,
                metadata JSON NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
                INDEX idx_user_type (user_id, event_type)
            )
        `);

        // Create an admin user if it doesn't exist
        const adminPhone = process.env.ADMIN_PHONE || '9999999999';
        const adminPin = process.env.ADMIN_PIN || '1234';
        const bcrypt = require('bcrypt');
        const pinHash = await bcrypt.hash(adminPin, 10);

        await connection.query(`
            INSERT IGNORE INTO users (name, phone, pin_hash, balance, is_active)
            VALUES ('Admin User', ?, ?, 10000.00, TRUE)
        `, [adminPhone, pinHash]);

        console.log('Database setup completed successfully!');
        
    } catch (error) {
        console.error('Database setup failed:', error);
        process.exit(1);
    } finally {
        if (connection) {
            await connection.end();
        }
    }
}

setupDatabase();