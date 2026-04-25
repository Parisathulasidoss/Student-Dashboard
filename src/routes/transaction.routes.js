const express = require('express');
const router = express.Router();
const { authMiddleware } = require('../middleware/auth');
const { getConnection } = require('../config/database');
const { calculateFraudScore } = require('../utils/fraudDetection');

// Get user's transactions
router.get('/', authMiddleware, async (req, res) => {
    const userId = req.user.userId;
    const limit = parseInt(req.query.limit) || 20;
    const connection = await getConnection();

    try {
        const [transactions] = await connection.query(
            `SELECT t.*, 
                    sender.phone as sender_phone, 
                    recipient.phone as recipient_phone
             FROM transactions t
             LEFT JOIN users sender ON t.sender_id = sender.id
             LEFT JOIN users recipient ON t.recipient_id = recipient.id
             WHERE t.sender_id = ? OR t.recipient_id = ?
             ORDER BY t.created_at DESC
             LIMIT ?`,
            [userId, userId, limit]
        );

        res.json({ transactions });

    } catch (error) {
        console.error('Error fetching transactions:', error);
        res.status(500).json({ error: 'Failed to fetch transactions' });
    } finally {
        connection.release();
    }
});

// Create new transaction
router.post('/', authMiddleware, async (req, res) => {
    const { recipient_phone, amount, type = 'transfer' } = req.body;
    const senderId = req.user.userId;
    const connection = await getConnection();

    try {
        await connection.beginTransaction();

        // Validate amount
        if (!amount || amount <= 0) {
            return res.status(400).json({ error: 'Invalid amount' });
        }

        // Get sender's account
        const [senders] = await connection.query(
            'SELECT balance, is_active FROM users WHERE id = ? FOR UPDATE',
            [senderId]
        );

        if (senders.length === 0 || !senders[0].is_active) {
            await connection.rollback();
            return res.status(400).json({ error: 'Sender account unavailable' });
        }

        const sender = senders[0];

        // Check balance
        if (sender.balance < amount) {
            await connection.rollback();
            return res.status(400).json({ error: 'Insufficient balance' });
        }

        // Get recipient's account
        const [recipients] = await connection.query(
            'SELECT id, is_active FROM users WHERE phone = ? FOR UPDATE',
            [recipient_phone]
        );

        if (recipients.length === 0 || !recipients[0].is_active) {
            await connection.rollback();
            return res.status(400).json({ error: 'Recipient account unavailable' });
        }

        const recipientId = recipients[0].id;

        // Calculate fraud score
        const fraudScore = await calculateFraudScore(connection, {
            senderId,
            recipientId,
            amount,
            type
        });

        let status = 'pending';
        if (fraudScore > 0.8) {
            status = 'blocked';
        } else if (fraudScore < 0.3) {
            status = 'completed';
        }

        // Create transaction record
        const [result] = await connection.query(
            `INSERT INTO transactions 
                (sender_id, recipient_id, amount, transaction_type, fraud_score, status)
             VALUES (?, ?, ?, ?, ?, ?)`,
            [senderId, recipientId, amount, type, fraudScore, status]
        );

        // If transaction is completed, update balances
        if (status === 'completed') {
            await connection.query(
                'UPDATE users SET balance = balance - ? WHERE id = ?',
                [amount, senderId]
            );

            await connection.query(
                'UPDATE users SET balance = balance + ? WHERE id = ?',
                [amount, recipientId]
            );
        }

        // Log security event if fraud score is high
        if (fraudScore > 0.5) {
            await connection.query(
                `INSERT INTO security_events 
                    (user_id, event_type, description, severity, metadata)
                 VALUES (?, ?, ?, ?, ?)`,
                [
                    senderId,
                    'suspicious_activity',
                    'High-risk transaction detected',
                    'high',
                    JSON.stringify({ transaction_id: result.insertId, fraud_score: fraudScore })
                ]
            );
        }

        await connection.commit();

        res.json({
            message: 'Transaction processed',
            transaction_id: result.insertId,
            status,
            fraud_score: fraudScore
        });

    } catch (error) {
        await connection.rollback();
        console.error('Transaction error:', error);
        res.status(500).json({ error: 'Transaction failed' });
    } finally {
        connection.release();
    }
});

module.exports = router;