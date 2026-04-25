async function calculateFraudScore(connection, { senderId, recipientId, amount, type }) {
    try {
        let score = 0;
        const hourAgo = new Date(Date.now() - 60 * 60 * 1000);

        // Check transaction velocity
        const [recentTransactions] = await connection.query(
            `SELECT COUNT(*) as count, SUM(amount) as total
             FROM transactions 
             WHERE sender_id = ? 
             AND created_at > ?
             AND status != 'failed'`,
            [senderId, hourAgo]
        );

        const { count, total } = recentTransactions[0];

        // High frequency check
        if (count > 5) score += 0.3;
        
        // High amount in short time check
        if (total > 50000) score += 0.3;

        // Large amount check
        if (amount > 10000) score += 0.2;

        // Night time check (10 PM to 6 AM)
        const hour = new Date().getHours();
        if (hour >= 22 || hour <= 6) score += 0.2;

        // New recipient check
        const [previousTransactions] = await connection.query(
            `SELECT COUNT(*) as count
             FROM transactions 
             WHERE sender_id = ? 
             AND recipient_id = ?
             AND status = 'completed'`,
            [senderId, recipientId]
        );

        if (previousTransactions[0].count === 0) score += 0.1;

        // Round amount check
        if (amount % 1000 === 0 && amount > 1000) score += 0.1;

        return Math.min(score, 1);
    } catch (error) {
        console.error('Error calculating fraud score:', error);
        return 0.5; // Default medium risk on error
    }
}

module.exports = { calculateFraudScore };