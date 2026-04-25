const express = require('express');
const router = express.Router();
const { authMiddleware } = require('../middleware/auth');
const { getConnection } = require('../config/database');

// Get user profile
router.get('/profile', authMiddleware, async (req, res) => {
    const userId = req.user.userId;
    const connection = await getConnection();

    try {
        const [users] = await connection.query(
            `SELECT id, name, phone, balance, is_active, last_login, created_at
             FROM users WHERE id = ?`,
            [userId]
        );

        if (users.length === 0) {
            return res.status(404).json({ error: 'User not found' });
        }

        res.json({ user: users[0] });

    } catch (error) {
        console.error('Error fetching profile:', error);
        res.status(500).json({ error: 'Failed to fetch profile' });
    } finally {
        connection.release();
    }
});

// Get user balance
router.get('/balance', authMiddleware, async (req, res) => {
    const userId = req.user.userId;
    const connection = await getConnection();

    try {
        const [users] = await connection.query(
            'SELECT balance FROM users WHERE id = ?',
            [userId]
        );

        if (users.length === 0) {
            return res.status(404).json({ error: 'User not found' });
        }

        res.json({ balance: users[0].balance });

    } catch (error) {
        console.error('Error fetching balance:', error);
        res.status(500).json({ error: 'Failed to fetch balance' });
    } finally {
        connection.release();
    }
});

// Get security events
router.get('/security-events', authMiddleware, async (req, res) => {
    const userId = req.user.userId;
    const limit = parseInt(req.query.limit) || 10;
    const connection = await getConnection();

    try {
        const [events] = await connection.query(
            `SELECT * FROM security_events 
             WHERE user_id = ?
             ORDER BY created_at DESC
             LIMIT ?`,
            [userId, limit]
        );

        res.json({ events });

    } catch (error) {
        console.error('Error fetching security events:', error);
        res.status(500).json({ error: 'Failed to fetch security events' });
    } finally {
        connection.release();
    }
});

// Update user profile
router.put('/profile', authMiddleware, async (req, res) => {
    const userId = req.user.userId;
    const { name } = req.body;
    const connection = await getConnection();

    try {
        if (!name || name.trim().length === 0) {
            return res.status(400).json({ error: 'Name is required' });
        }

        await connection.query(
            'UPDATE users SET name = ? WHERE id = ?',
            [name.trim(), userId]
        );

        res.json({ message: 'Profile updated successfully' });

    } catch (error) {
        console.error('Error updating profile:', error);
        res.status(500).json({ error: 'Failed to update profile' });
    } finally {
        connection.release();
    }
});

module.exports = router;