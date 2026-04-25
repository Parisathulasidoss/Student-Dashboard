const express = require('express');
const router = express.Router();
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const { getConnection } = require('../config/database');
const { validatePhone, validatePin } = require('../utils/validators');
const { authMiddleware } = require('../middleware/auth');

// Register new user
router.post('/auth/register', async (req, res) => {
    const { name, phone, pin } = req.body;
    const connection = await getConnection();

    try {
        // Validate input
        if (!name || !validatePhone(phone) || !validatePin(pin)) {
            return res.status(400).json({ error: 'Invalid input data' });
        }

        // Check if phone already exists
        const [existing] = await connection.query(
            'SELECT id FROM users WHERE phone = ?',
            [phone]
        );

        if (existing.length > 0) {
            return res.status(409).json({ error: 'Phone number already registered' });
        }

        // Hash PIN
        const pinHash = await bcrypt.hash(pin, 10);

        // Create user
        const [result] = await connection.query(
            'INSERT INTO users (name, phone, pin_hash) VALUES (?, ?, ?)',
            [name, phone, pinHash]
        );

        // Generate token
        const token = jwt.sign(
            { userId: result.insertId, phone },
            process.env.JWT_SECRET,
            { expiresIn: process.env.JWT_EXPIRES_IN }
        );

        // Log security event
        await connection.query(
            'INSERT INTO security_events (user_id, event_type, description, severity) VALUES (?, ?, ?, ?)',
            [result.insertId, 'login_success', 'New account registration', 'low']
        );

        res.status(201).json({
            message: 'Registration successful',
            token,
            user: {
                id: result.insertId,
                name,
                phone,
                balance: 1000.00 // Default starting balance
            }
        });

    } catch (error) {
        console.error('Registration error:', error);
        res.status(500).json({ error: 'Registration failed' });
    } finally {
        connection.release();
    }
});

// Login
router.post('/auth/login', async (req, res) => {
    const { phone, pin } = req.body;
    const connection = await getConnection();

    try {
        // Validate input
        if (!validatePhone(phone) || !validatePin(pin)) {
            return res.status(400).json({ error: 'Invalid credentials' });
        }

        // Get user
        const [users] = await connection.query(
            'SELECT * FROM users WHERE phone = ?',
            [phone]
        );

        if (users.length === 0) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }

        const user = users[0];

        // Check if account is locked
        if (user.failed_login_attempts >= process.env.MAX_LOGIN_ATTEMPTS) {
            return res.status(401).json({ error: 'Account locked. Please contact support.' });
        }

        // Verify PIN
        const validPin = await bcrypt.compare(pin, user.pin_hash);

        if (!validPin) {
            // Increment failed attempts
            await connection.query(
                'UPDATE users SET failed_login_attempts = failed_login_attempts + 1 WHERE id = ?',
                [user.id]
            );

            // Log security event
            await connection.query(
                'INSERT INTO security_events (user_id, event_type, description, severity) VALUES (?, ?, ?, ?)',
                [user.id, 'login_failed', 'Invalid PIN attempt', 'medium']
            );

            return res.status(401).json({ error: 'Invalid credentials' });
        }

        // Reset failed attempts and update last login
        await connection.query(
            'UPDATE users SET failed_login_attempts = 0, last_login = CURRENT_TIMESTAMP WHERE id = ?',
            [user.id]
        );

        // Generate token
        const token = jwt.sign(
            { userId: user.id, phone },
            process.env.JWT_SECRET,
            { expiresIn: process.env.JWT_EXPIRES_IN }
        );

        // Log successful login
        await connection.query(
            'INSERT INTO security_events (user_id, event_type, description, severity) VALUES (?, ?, ?, ?)',
            [user.id, 'login_success', 'Successful login', 'low']
        );

        res.json({
            token,
            user: {
                id: user.id,
                name: user.name,
                phone: user.phone,
                balance: user.balance
            }
        });

    } catch (error) {
        console.error('Login error:', error);
        res.status(500).json({ error: 'Login failed' });
    } finally {
        connection.release();
    }
});

// Change PIN
router.post('/change-pin', authMiddleware, async (req, res) => {
    const { currentPin, newPin } = req.body;
    const userId = req.user.userId;
    const connection = await getConnection();

    try {
        // Validate new PIN
        if (!validatePin(newPin)) {
            return res.status(400).json({ error: 'Invalid PIN format' });
        }

        // Get user
        const [users] = await connection.query(
            'SELECT pin_hash FROM users WHERE id = ?',
            [userId]
        );

        if (users.length === 0) {
            return res.status(404).json({ error: 'User not found' });
        }

        // Verify current PIN
        const validPin = await bcrypt.compare(currentPin, users[0].pin_hash);
        if (!validPin) {
            return res.status(401).json({ error: 'Current PIN is incorrect' });
        }

        // Hash and update new PIN
        const newPinHash = await bcrypt.hash(newPin, 10);
        await connection.query(
            'UPDATE users SET pin_hash = ? WHERE id = ?',
            [newPinHash, userId]
        );

        // Log security event
        await connection.query(
            'INSERT INTO security_events (user_id, event_type, description, severity) VALUES (?, ?, ?, ?)',
            [userId, 'pin_changed', 'PIN changed successfully', 'high']
        );

        res.json({ message: 'PIN updated successfully' });

    } catch (error) {
        console.error('PIN change error:', error);
        res.status(500).json({ error: 'Failed to update PIN' });
    } finally {
        connection.release();
    }
});

module.exports = router;