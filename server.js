const express = require('express');
const cors = require('cors');
const mysql = require('mysql2/promise');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const app = express();
const port = process.env.PORT || 5001; // Try port 5001 if 5000 is taken

// Enable CORS for all routes
app.use(cors({
    origin: '*', // In production, replace with your frontend domain
    methods: ['GET', 'POST', 'PUT', 'DELETE'],
    allowedHeaders: ['Content-Type', 'Authorization']
}));

app.use(express.json());

// Request logging middleware
app.use((req, res, next) => {
    console.log(`${new Date().toISOString()} ${req.method} ${req.url}`);
    next();
});

// Error handling middleware
app.use((err, req, res, next) => {
    console.error('Error:', err);
    res.status(500).json({ 
        error: 'Internal server error', 
        message: process.env.NODE_ENV === 'development' ? err.message : undefined 
    });
});

// Database connection configuration
const dbConfig = {
    host: 'localhost',
    user: 'banking',        // MySQL root username
    password: 'parisasanjay',        // Your MySQL root password (blank by default)
    database: 'rural_banking',
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0
};

// Create database connection pool
const pool = mysql.createPool(dbConfig);

// Test database connection on startup
pool.getConnection()
    .then(connection => {
        console.log('Database connected successfully');
        connection.release();
    })
    .catch(err => {
        console.error('Failed to connect to database:', err);
        process.exit(1);
    });

// Middleware to check database connection
app.use(async (req, res, next) => {
    let connection;
    try {
        connection = await pool.getConnection();
        req.db = connection;
        next();
    } catch (err) {
        console.error('Database connection failed:', err);
        res.status(500).json({ 
            error: 'Database connection failed',
            message: process.env.NODE_ENV === 'development' ? err.message : undefined
        });
    } finally {
        if (connection) connection.release();
    }
});

// User registration endpoint
app.post('/api/register', async (req, res) => {
    const { name, phone, pin } = req.body;
    const db = req.db;

    try {
        // Input validation
        if (!name || !phone || !pin) {
            return res.status(400).json({ error: 'All fields are required' });
        }

        if (!/^[6-9]\d{9}$/.test(phone)) {
            return res.status(400).json({ error: 'Invalid phone number format' });
        }

        if (!/^\d{4}$/.test(pin)) {
            return res.status(400).json({ error: 'PIN must be exactly 4 digits' });
        }

        // Check if phone number already exists
        const [existing] = await db.query('SELECT id FROM users WHERE phone = ?', [phone]);
        if (existing.length > 0) {
            return res.status(409).json({ error: 'Phone number already registered' });
        }

        // Hash the PIN
        const pin_hash = await bcrypt.hash(pin, 10);

        // Insert new user
        const [result] = await db.query(
            'INSERT INTO users (name, phone, pin_hash) VALUES (?, ?, ?)',
            [name, phone, pin_hash]
        );

        // Create session token
        const token = jwt.sign(
            { userId: result.insertId, phone },
            'your-secret-key', // Replace with actual secret key in production
            { expiresIn: '24h' }
        );

        // Set up default transaction limits for new user
        await db.query(
            'INSERT INTO transaction_limits (user_id) VALUES (?)',
            [result.insertId]
        );

        // Get user data to return
        const [userData] = await db.query(
            'SELECT id, name, phone, balance, is_active FROM users WHERE id = ?',
            [result.insertId]
        );

        res.status(201).json({
            message: 'Registration successful',
            token,
            user: userData[0]
        });

    } catch (err) {
        console.error('Registration error:', err);
        res.status(500).json({ error: 'Registration failed' });
    } finally {
        db.release();
    }
});

// Start the server with error handling
const server = app.listen(port)
    .on('error', (err) => {
        if (err.code === 'EADDRINUSE') {
            console.error(`Port ${port} is already in use. Trying port ${port + 1}...`);
            // Try next port
            app.listen(port + 1)
                .on('error', (err) => {
                    console.error('Failed to start server:', err.message);
                    process.exit(1);
                })
                .on('listening', () => {
                    console.log(`Server running on port ${port + 1}`);
                });
        } else {
            console.error('Failed to start server:', err.message);
            process.exit(1);
        }
    })
    .on('listening', () => {
        console.log(`Server running on port ${port}`);
    });