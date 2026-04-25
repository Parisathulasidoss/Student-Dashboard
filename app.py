from flask import Flask, request, jsonify, render_template, session
from flask_cors import CORS
import mysql.connector
from mysql.connector import Error
import hashlib
import jwt
import datetime
import os
import secrets
import json
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
import logging
from functools import wraps
import time
from collections import defaultdict
import threading
import re
from werkzeug.security import generate_password_hash, check_password_hash
import socket
from cryptography.fernet import Fernet

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('rural_banking.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

app = Flask(__name__, template_folder='.')
app.secret_key = os.getenv('SECRET_KEY', secrets.token_hex(32))
CORS(app, supports_credentials=True)

# Configuration
class Config:
    # Database
    DB_HOST = os.getenv('DB_HOST', 'localhost')
    DB_USER = os.getenv('DB_USER', 'root')
    DB_PASSWORD = os.getenv('DB_PASSWORD', 'ajay2007')
    DB_NAME = os.getenv('DB_NAME', 'rural_banking')
    
    # Security
    JWT_SECRET = os.getenv('JWT_SECRET', secrets.token_hex(32))
    JWT_EXPIRY_HOURS = int(os.getenv('JWT_EXPIRY_HOURS', '24'))
    ENCRYPTION_KEY = os.getenv('ENCRYPTION_KEY', Fernet.generate_key().decode())
    
    # Fraud Detection
    FRAUD_THRESHOLD = float(os.getenv('FRAUD_THRESHOLD', '0.7'))
    MAX_DAILY_AMOUNT = float(os.getenv('MAX_DAILY_AMOUNT', '50000'))
    MAX_TRANSACTION_AMOUNT = float(os.getenv('MAX_TRANSACTION_AMOUNT', '25000'))
    
    # Rate Limiting
    MAX_REQUESTS_PER_MINUTE = int(os.getenv('MAX_REQUESTS_PER_MINUTE', '60'))
    MAX_LOGIN_ATTEMPTS = int(os.getenv('MAX_LOGIN_ATTEMPTS', '3'))

config = Config()

# Rate limiting storage
rate_limit_storage = defaultdict(lambda: {'requests': [], 'blocked_until': 0})
rate_limit_lock = threading.Lock()

# Initialize encryption
fernet = Fernet(config.ENCRYPTION_KEY.encode())

class SecurityManager:
    @staticmethod
    def encrypt_data(data):
        """Encrypt sensitive data"""
        if isinstance(data, str):
            data = data.encode()
        return fernet.encrypt(data).decode()
    
    @staticmethod
    def decrypt_data(encrypted_data):
        """Decrypt sensitive data"""
        try:
            return fernet.decrypt(encrypted_data.encode()).decode()
        except Exception:
            return None
    
    @staticmethod
    def hash_pin(pin):
        """Hash PIN with salt"""
        salt = secrets.token_hex(16)
        pin_hash = hashlib.pbkdf2_hmac('sha256', pin.encode(), salt.encode(), 100000)
        return f"{salt}${pin_hash.hex()}"
    
    @staticmethod
    def verify_pin(pin, stored_hash):
        """Verify PIN against stored hash"""
        try:
            salt, pin_hash = stored_hash.split('$')
            computed_hash = hashlib.pbkdf2_hmac('sha256', pin.encode(), salt.encode(), 100000)
            return pin_hash == computed_hash.hex()
        except Exception:
            return False
    
    @staticmethod
    def generate_device_fingerprint(request):
        """Generate device fingerprint for security"""
        user_agent = request.headers.get('User-Agent', '')
        accept_language = request.headers.get('Accept-Language', '')
        accept_encoding = request.headers.get('Accept-Encoding', '')
        
        fingerprint_data = f"{user_agent}|{accept_language}|{accept_encoding}"
        return hashlib.sha256(fingerprint_data.encode()).hexdigest()[:32]
    
    @staticmethod
    def validate_phone(phone):
        """Validate Indian phone number"""
        return phone is not None and re.match(r'^[6-9]\d{9}$', phone) is not None
    
    @staticmethod
    def validate_pin(pin):
        """Validate PIN format"""
        return len(pin) == 4 and pin.isdigit()
    
    @staticmethod
    def generate_otp():
        """Generate secure OTP"""
        return str(secrets.randbelow(9000) + 1000)

class DatabaseManager:
    def __init__(self):
        self.connection = None
        self.connection_pool = []
        self.pool_size = 5
        self.init_connection_pool()
    
    def create_database_and_tables(self):
        """Create database and tables if they don't exist"""
        try:
            # First connect without specifying database
            connection = mysql.connector.connect(
                host=config.DB_HOST,
                user=config.DB_USER,
                password=config.DB_PASSWORD,
                connection_timeout=10
            )
            cursor = connection.cursor()
            
            # Create database if it doesn't exist
            cursor.execute(f"CREATE DATABASE IF NOT EXISTS {config.DB_NAME}")
            logger.info(f"Database '{config.DB_NAME}' created or already exists")
            
            # Use the database
            cursor.execute(f"USE {config.DB_NAME}")
            
            # Create tables
            tables_sql = [
                """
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
                """,
                """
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
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    completed_at TIMESTAMP NULL,
                    INDEX idx_sender (sender_id),
                    INDEX idx_recipient (recipient_id),
                    INDEX idx_created_at (created_at),
                    INDEX idx_status (status),
                    INDEX idx_fraud_score (fraud_score)
                )
                """,
                """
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
                    INDEX idx_user (user_id),
                    INDEX idx_fraud_score (fraud_score),
                    INDEX idx_status (investigation_status),
                    INDEX idx_created_at (created_at)
                )
                """,
                """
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
                    INDEX idx_user (user_id),
                    INDEX idx_event_type (event_type),
                    INDEX idx_severity (severity),
                    INDEX idx_created_at (created_at)
                )
                """,
                """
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
                )
                """
            ]
            
            for sql in tables_sql:
                cursor.execute(sql)
            
            connection.commit()
            cursor.close()
            connection.close()
            logger.info("Database tables created successfully")
            return True
            
        except Error as e:
            logger.error(f"Failed to create database and tables: {e}")
            return False
    
    def init_connection_pool(self):
        """Initialize connection pool for better performance"""
        # First create database and tables
        self.create_database_and_tables()
        
        for _ in range(self.pool_size):
            try:
                connection = mysql.connector.connect(
                    host=config.DB_HOST,
                    database=config.DB_NAME,
                    user=config.DB_USER,
                    password=config.DB_PASSWORD,
                    autocommit=True,
                    connection_timeout=10
                )
                self.connection_pool.append(connection)
            except Error as e:
                logger.error(f"Failed to create database connection: {e}")
    
    def get_connection(self):
        """Get connection from pool"""
        if self.connection_pool:
            connection = self.connection_pool.pop()
            if connection.is_connected():
                return connection
            else:
                # Reconnect if connection is lost
                try:
                    connection.reconnect(attempts=3, delay=1)
                    return connection
                except Error:
                    pass
        
        # Create new connection if pool is empty
        try:
            return mysql.connector.connect(
                host=config.DB_HOST,
                database=config.DB_NAME,
                user=config.DB_USER,
                password=config.DB_PASSWORD,
                autocommit=True,
                connection_timeout=10
            )
        except Error as e:
            logger.error(f"Database connection failed: {e}")
            return None
    
    def return_connection(self, connection):
        """Return connection to pool"""
        if connection and connection.is_connected() and len(self.connection_pool) < self.pool_size:
            self.connection_pool.append(connection)
        elif connection:
            connection.close()
    
    def execute_query(self, query, params=None, fetch_result=False):
        """Execute database query with proper error handling"""
        connection = self.get_connection()
        if not connection:
            return None
        
        try:
            cursor = connection.cursor(dictionary=True if fetch_result else False)
            cursor.execute(query, params or ())
            
            if fetch_result:
                result = cursor.fetchall() if 'SELECT' in query.upper() else cursor.fetchone()
            else:
                result = cursor.lastrowid if 'INSERT' in query.upper() else cursor.rowcount
            
            cursor.close()
            return result
        except Error as e:
            logger.error(f"Query execution error: {e}")
            return None
        finally:
            self.return_connection(connection)
    
    def execute_transaction(self, queries):
        """Execute multiple queries in a transaction"""
        connection = self.get_connection()
        if not connection:
            return False
        
        try:
            connection.start_transaction()
            cursor = connection.cursor()
            
            for query, params in queries:
                cursor.execute(query, params or ())
            
            connection.commit()
            cursor.close()
            return True
        except Error as e:
            logger.error(f"Transaction error: {e}")
            connection.rollback()
            return False
        finally:
            self.return_connection(connection)

class AdvancedFraudDetector:
    def __init__(self):
        self.model = IsolationForest(contamination=0.1, random_state=42, n_estimators=100)
        self.scaler = StandardScaler()
        self.is_trained = False
        self.feature_importance = {}
        self.risk_rules = self.load_risk_rules()
    
    def load_risk_rules(self):
        """Load predefined risk rules"""
        return {
            'high_amount_velocity': {'threshold': 25000, 'time_window': 3600, 'weight': 0.3},
            'night_transactions': {'start_hour': 22, 'end_hour': 6, 'weight': 0.2},
            'round_amounts': {'amounts': [1000, 5000, 10000, 25000, 50000], 'weight': 0.15},
            'new_recipient': {'weight': 0.2},
            'amount_anomaly': {'multiplier': 3, 'weight': 0.25},
            'frequency_anomaly': {'max_per_hour': 5, 'weight': 0.2}
        }
    
    def extract_features(self, transaction, user_history=None):
        """Extract comprehensive features for fraud detection"""
        features = {}
        
        # Basic transaction features
        features['amount'] = transaction.get('amount', 0)
        features['hour'] = transaction.get('hour', 0)
        features['day_of_week'] = transaction.get('day_of_week', 0)
        features['is_weekend'] = 1 if features['day_of_week'] in [5, 6] else 0
        features['is_night'] = 1 if features['hour'] >= 22 or features['hour'] <= 6 else 0
        
        # Amount patterns
        features['is_round_amount'] = 1 if features['amount'] in self.risk_rules['round_amounts']['amounts'] else 0
        features['amount_log'] = np.log(features['amount'] + 1)
        
        # User behavioral features
        if user_history:
            features['avg_amount'] = np.mean([t['amount'] for t in user_history]) if user_history else features['amount']
            features['amount_deviation'] = abs(features['amount'] - features['avg_amount']) / (features['avg_amount'] + 1)
            features['transaction_count_today'] = len([t for t in user_history if t['date'] == transaction.get('date')])
            features['unique_recipients_today'] = len(set([t['recipient'] for t in user_history if t['date'] == transaction.get('date') and t['recipient']]))
        else:
            features['avg_amount'] = features['amount']
            features['amount_deviation'] = 0
            features['transaction_count_today'] = 1
            features['unique_recipients_today'] = 1
        
        # Velocity features
        features['amount_velocity_1h'] = transaction.get('amount_velocity_1h', 0)
        features['transaction_count_1h'] = transaction.get('transaction_count_1h', 0)
        
        return features
    
    def calculate_rule_based_score(self, features):
        """Calculate fraud score using rule-based approach"""
        score = 0.0
        risk_factors = []
        
        # High amount velocity
        if features['amount_velocity_1h'] > self.risk_rules['high_amount_velocity']['threshold']:
            score += self.risk_rules['high_amount_velocity']['weight']
            risk_factors.append('high_amount_velocity')
        
        # Night transactions
        if features['is_night']:
            score += self.risk_rules['night_transactions']['weight']
            risk_factors.append('night_transaction')
        
        # Round amounts
        if features['is_round_amount']:
            score += self.risk_rules['round_amounts']['weight']
            risk_factors.append('round_amount')
        
        # Amount anomaly
        if features['amount_deviation'] > self.risk_rules['amount_anomaly']['multiplier']:
            score += self.risk_rules['amount_anomaly']['weight']
            risk_factors.append('amount_anomaly')
        
        # High frequency
        if features['transaction_count_1h'] > self.risk_rules['frequency_anomaly']['max_per_hour']:
            score += self.risk_rules['frequency_anomaly']['weight']
            risk_factors.append('high_frequency')
        
        return min(score, 1.0), risk_factors
    
    def train_model(self, transactions):
        """Train the ML model with historical data"""
        if len(transactions) < 100:  # Need sufficient data
            logger.warning("Insufficient data for ML training, using rule-based only")
            return False
        
        try:
            features_list = []
            for transaction in transactions:
                features = self.extract_features(transaction)
                features_list.append(list(features.values()))
            
            # Scale features
            features_scaled = self.scaler.fit_transform(features_list)
            
            # Train model
            self.model.fit(features_scaled)
            self.is_trained = True
            
            logger.info(f"Fraud detection model trained with {len(transactions)} transactions")
            return True
        except Exception as e:
            logger.error(f"Model training failed: {e}")
            return False
    
    def detect_fraud(self, transaction, user_history=None):
        """Comprehensive fraud detection"""
        features = self.extract_features(transaction, user_history)
        
        # Rule-based score
        rule_score, risk_factors = self.calculate_rule_based_score(features)
        
        # ML-based score
        ml_score = 0.5  # Default
        if self.is_trained:
            try:
                features_scaled = self.scaler.transform([list(features.values())])
                anomaly_score = self.model.decision_function(features_scaled)[0]
                is_anomaly = self.model.predict(features_scaled)[0] == -1
                ml_score = max(0, min(1, (0.5 - anomaly_score) * 2))
            except Exception as e:
                logger.error(f"ML prediction failed: {e}")
        
        # Combine scores
        final_score = (rule_score * 0.7) + (ml_score * 0.3)
        is_fraud = final_score > config.FRAUD_THRESHOLD
        
        return {
            'is_fraud': is_fraud,
            'fraud_score': final_score,
            'rule_score': rule_score,
            'ml_score': ml_score,
            'risk_factors': risk_factors,
            'features': features
        }

class RateLimiter:
    @staticmethod
    def is_rate_limited(identifier, max_requests=60, window_seconds=60):
        """Check if identifier is rate limited"""
        current_time = time.time()
        
        with rate_limit_lock:
            client_data = rate_limit_storage[identifier]
            
            # Check if currently blocked
            if current_time < client_data['blocked_until']:
                return True
            
            # Clean old requests
            client_data['requests'] = [
                req_time for req_time in client_data['requests']
                if current_time - req_time < window_seconds
            ]
            
            # Check rate limit
            if len(client_data['requests']) >= max_requests:
                # Block for 1 hour
                client_data['blocked_until'] = current_time + 3600
                logger.warning(f"Rate limit exceeded for {identifier}")
                return True
            
            # Add current request
            client_data['requests'].append(current_time)
            return False

# Initialize components
db_manager = DatabaseManager()
fraud_detector = AdvancedFraudDetector()
security_manager = SecurityManager()
rate_limiter = RateLimiter()

# Helpers
def _first_row(result):
    """Return the first row when SELECT returned a list of rows."""
    if isinstance(result, list):
        return result[0] if result else None
    return result

# Decorators
def require_auth(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        token = request.headers.get('Authorization')
        if not token:
            return jsonify({'error': 'Authentication required'}), 401
        
        try:
            if token.startswith('Bearer '):
                token = token[7:]
            
            payload = jwt.decode(token, config.JWT_SECRET, algorithms=['HS256'])
            request.user_id = payload['user_id']
            request.user_phone = payload.get('phone')
            
            return f(*args, **kwargs)
        except jwt.ExpiredSignatureError:
            return jsonify({'error': 'Token expired'}), 401
        except jwt.InvalidTokenError:
            return jsonify({'error': 'Invalid token'}), 401
    
    return decorated_function

def rate_limit(max_requests=60):
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            client_ip = request.environ.get('HTTP_X_FORWARDED_FOR', request.remote_addr)
            
            if rate_limiter.is_rate_limited(client_ip, max_requests):
                return jsonify({'error': 'Rate limit exceeded'}), 429
            
            return f(*args, **kwargs)
        return decorated_function
    return decorator

def log_security_event(event_type, description, user_id=None, severity='medium'):
    """Log security events"""
    try:
        client_ip = request.environ.get('HTTP_X_FORWARDED_FOR', request.remote_addr)
        user_agent = request.headers.get('User-Agent', '')
        
        db_manager.execute_query(
            """INSERT INTO security_events (user_id, event_type, event_description, 
               severity, ip_address, user_agent, metadata) 
               VALUES (%s, %s, %s, %s, %s, %s, %s)""",
            (user_id, event_type, description, severity, client_ip, user_agent, 
             json.dumps({'timestamp': datetime.datetime.now().isoformat()}))
        )
    except Exception as e:
        logger.error(f"Failed to log security event: {e}")

# Routes
@app.route('/')
def index():
    return render_template('Home .html')

@app.route('/api/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'timestamp': datetime.datetime.now().isoformat(),
        'version': '1.0.0'
    })

@app.route('/api/register', methods=['POST'])
@rate_limit(max_requests=5)  # Strict limit for registration
def register():
    try:
        data = request.json
        if not data:
            return jsonify({'error': 'Invalid request data'}), 400
        
        name = data.get('name', '').strip()
        phone = data.get('phone', '').strip()
        pin = data.get('pin', '').strip()
        
        # Validate input
        if not all([name, phone, pin]):
            return jsonify({'error': 'All fields are required'}), 400
        
        if len(name) < 2 or len(name) > 50:
            return jsonify({'error': 'Name must be between 2-50 characters'}), 400
        
        if not security_manager.validate_phone(phone):
            return jsonify({'error': 'Invalid phone number format'}), 400
        
        if not security_manager.validate_pin(pin):
            return jsonify({'error': 'PIN must be exactly 4 digits'}), 400
        
        # Check if user exists
        existing_user = db_manager.execute_query(
            "SELECT id FROM users WHERE phone = %s", (phone,), fetch_result=True
        )
        
        if existing_user:
            log_security_event('registration_attempt', f'Duplicate registration attempt for phone {phone}')
            return jsonify({'error': 'Phone number already registered'}), 409
        
        # Create user
        pin_hash = security_manager.hash_pin(pin)
        device_fingerprint = security_manager.generate_device_fingerprint(request)
        
        user_id = db_manager.execute_query(
            """INSERT INTO users (name, phone, pin_hash, balance, created_at) 
               VALUES (%s, %s, %s, %s, %s)""",
            (name, phone, pin_hash, 1000.0, datetime.datetime.now())
        )
        
        if not user_id:
            return jsonify({'error': 'Registration failed'}), 500
        
        # Create default transaction limits
        db_manager.execute_query(
            """INSERT INTO transaction_limits (user_id, daily_limit, monthly_limit, per_transaction_limit) 
               VALUES (%s, %s, %s, %s)""",
            (user_id, config.MAX_DAILY_AMOUNT, config.MAX_DAILY_AMOUNT * 30, config.MAX_TRANSACTION_AMOUNT)
        )
        
        # Generate JWT token
        token_payload = {
            'user_id': user_id,
            'phone': phone,
            'device_fingerprint': device_fingerprint,
            'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=config.JWT_EXPIRY_HOURS),
            'iat': datetime.datetime.utcnow()
        }
        
        token = jwt.encode(token_payload, config.JWT_SECRET, algorithm='HS256')
        
        # Log successful registration
        log_security_event('registration_success', f'New user registered: {name}', user_id, 'low')
        
        return jsonify({
            'message': 'Registration successful',
            'token': token,
            'user': {
                'id': user_id,
                'name': name,
                'phone': phone,
                'balance': 1000.0
            }
        }), 201
        
    except Exception as e:
        logger.error(f"Registration error: {e}")
        return jsonify({'error': 'Registration failed'}), 500

@app.route('/api/login', methods=['POST'])
@rate_limit(max_requests=10)
def login():
    try:
        data = request.json
        if not data:
            return jsonify({'error': 'Invalid request data'}), 400
        
        phone = data.get('phone', '').strip()
        pin = data.get('pin', '').strip()
        
        if not all([phone, pin]):
            return jsonify({'error': 'Phone and PIN are required'}), 400
        
        if not security_manager.validate_phone(phone):
            return jsonify({'error': 'Invalid phone number format'}), 400
        
        # Get user with security info
        user = db_manager.execute_query(
            """SELECT id, name, phone, pin_hash, balance, is_active, failed_login_attempts
               FROM users WHERE phone = %s""",
            (phone,), fetch_result=True
        )
        user = _first_row(user)
        
        if not user:
            log_security_event('login_failed', f'Login attempt for non-existent user: {phone}', severity='medium')
            return jsonify({'error': 'Invalid credentials'}), 401
        
        # Check if account is active
        if not user['is_active']:
            log_security_event('login_blocked', f'Login attempt for inactive account: {phone}', user['id'], 'medium')
            return jsonify({'error': 'Account deactivated. Contact support.'}), 403
        
        # Check if account is locked due to failed attempts
        if user['failed_login_attempts'] >= config.MAX_LOGIN_ATTEMPTS:
            log_security_event('login_blocked', f'Login attempt for locked account: {phone}', user['id'], 'high')
            return jsonify({'error': 'Account temporarily locked. Try again later.'}), 423
        
        # Verify PIN
        if not security_manager.verify_pin(pin, user['pin_hash']):
            # Increment failed attempts
            failed_attempts = user['failed_login_attempts'] + 1
            db_manager.execute_query(
                "UPDATE users SET failed_login_attempts = %s, last_login = %s WHERE id = %s",
                (failed_attempts, datetime.datetime.now(), user['id'])
            )
            
            log_security_event('login_failed', f'Invalid PIN for user: {phone}', user['id'], 'medium')
            
            remaining_attempts = config.MAX_LOGIN_ATTEMPTS - failed_attempts
            if remaining_attempts <= 0:
                return jsonify({'error': 'Account locked due to multiple failed attempts'}), 423
            
            return jsonify({
                'error': f'Invalid credentials. {remaining_attempts} attempts remaining.'
            }), 401
        
        # Reset failed attempts on successful login
        device_fingerprint = security_manager.generate_device_fingerprint(request)
        db_manager.execute_query(
            "UPDATE users SET failed_login_attempts = 0, last_login = %s WHERE id = %s",
            (datetime.datetime.now(), user['id'])
        )
        
        # Generate JWT token
        token_payload = {
            'user_id': user['id'],
            'phone': user['phone'],
            'device_fingerprint': device_fingerprint,
            'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=config.JWT_EXPIRY_HOURS),
            'iat': datetime.datetime.utcnow()
        }
        
        token = jwt.encode(token_payload, config.JWT_SECRET, algorithm='HS256')
        
        # Log successful login
        log_security_event('login_success', f'Successful login for user: {phone}', user['id'], 'low')
        
        # Load recent transaction history for fraud detection training
        recent_transactions = db_manager.execute_query(
            """SELECT amount, HOUR(created_at) as hour, DAYOFWEEK(created_at) as day_of_week,
               DATE(created_at) as date, recipient_id as recipient
               FROM transactions 
               WHERE sender_id = %s AND created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)
               ORDER BY created_at DESC LIMIT 100""",
            (user['id'],), fetch_result=True
        )
        
        if recent_transactions:
            fraud_detector.train_model(recent_transactions)
        
        return jsonify({
            'message': 'Login successful',
            'token': token,
            'user': {
                'id': user['id'],
                'name': user['name'],
                'phone': user['phone'],
                'balance': float(user['balance'])
            }
        }), 200
        
    except Exception as e:
        logger.error(f"Login error: {e}")
        return jsonify({'error': 'Login failed'}), 500

@app.route('/api/balance', methods=['GET'])
@require_auth
@rate_limit(max_requests=30)
def get_balance():
    try:
        user = db_manager.execute_query(
            "SELECT balance, name FROM users WHERE id = %s AND is_active = TRUE",
            (request.user_id,), fetch_result=True
        )
        user = _first_row(user)
        
        if not user:
            return jsonify({'error': 'User not found'}), 404
        
        return jsonify({
            'balance': float(user['balance']),
            'name': user['name']
        }), 200
        
    except Exception as e:
        logger.error(f"Balance retrieval error: {e}")
        return jsonify({'error': 'Failed to retrieve balance'}), 500

@app.route('/api/transaction', methods=['POST'])
@require_auth
@rate_limit(max_requests=20)
def create_transaction():
    try:
        data = request.json
        if not data:
            return jsonify({'error': 'Invalid request data'}), 400
        
        recipient_phone = data.get('recipient_phone', '').strip()
        amount = data.get('amount')
        transaction_type = data.get('type', 'transfer')
        description = data.get('description', '').strip()
        
        # Validate input
        try:
            amount = float(amount)
        except (TypeError, ValueError):
            return jsonify({'error': 'Invalid amount format'}), 400
        
        if amount <= 0:
            return jsonify({'error': 'Amount must be positive'}), 400
        
        if amount > config.MAX_TRANSACTION_AMOUNT:
            return jsonify({'error': f'Amount exceeds maximum limit of ₹{config.MAX_TRANSACTION_AMOUNT:,.2f}'}), 400
        
        if transaction_type == 'transfer' and not security_manager.validate_phone(recipient_phone):
            return jsonify({'error': 'Invalid recipient phone number'}), 400
        
        # Get sender info with transaction limits
        sender_info = db_manager.execute_query(
            """SELECT u.balance, u.phone, u.name, tl.daily_limit, tl.per_transaction_limit
               FROM users u
               LEFT JOIN transaction_limits tl ON u.id = tl.user_id
               WHERE u.id = %s AND u.is_active = TRUE""",
            (request.user_id,), fetch_result=True
        )
        sender_info = _first_row(sender_info)
        
        if not sender_info:
            return jsonify({'error': 'Sender account not found or inactive'}), 404
        
        # Check balance
        if sender_info['balance'] < amount:
            return jsonify({'error': 'Insufficient balance'}), 400
        
        # Check per-transaction limit
        per_tx_limit = sender_info['per_transaction_limit'] or config.MAX_TRANSACTION_AMOUNT
        if amount > per_tx_limit:
            return jsonify({'error': f'Amount exceeds per-transaction limit of ₹{per_tx_limit:,.2f}'}), 400
        
        # Check daily limit
        daily_limit = sender_info['daily_limit'] or config.MAX_DAILY_AMOUNT
        daily_spent = db_manager.execute_query(
            """SELECT COALESCE(SUM(amount), 0) as spent 
               FROM transactions 
               WHERE sender_id = %s AND DATE(created_at) = CURDATE() 
               AND status = 'completed'""",
            (request.user_id,), fetch_result=True
        )
        daily_spent = _first_row(daily_spent)
        
        if daily_spent and (daily_spent['spent'] + amount) > daily_limit:
            return jsonify({'error': f'Daily limit of ₹{daily_limit:,.2f} would be exceeded'}), 400
        
        # Get recipient info for transfers
        recipient = None
        recipient_id = None
        if transaction_type == 'transfer':
            recipient = db_manager.execute_query(
                "SELECT id, name, is_active FROM users WHERE phone = %s",
                (recipient_phone,), fetch_result=True
            )
            recipient = _first_row(recipient)
            
            if not recipient:
                return jsonify({'error': 'Recipient not found'}), 404
            
            if not recipient['is_active']:
                return jsonify({'error': 'Recipient account is inactive'}), 400
            
            recipient_id = recipient['id']
        
        # Get user transaction history for fraud detection
        user_history = db_manager.execute_query(
            """SELECT amount, HOUR(created_at) as hour, DAYOFWEEK(created_at) as day_of_week,
               DATE(created_at) as date, recipient_id as recipient
               FROM transactions 
               WHERE sender_id = %s AND created_at >= DATE_SUB(NOW(), INTERVAL 7 DAY)
               ORDER BY created_at DESC""",
            (request.user_id,), fetch_result=True
        )
        
        # Calculate velocity metrics
        now = datetime.datetime.now()
        hour_ago = now - datetime.timedelta(hours=1)
        
        recent_velocity = db_manager.execute_query(
            """SELECT COUNT(*) as count, COALESCE(SUM(amount), 0) as amount
               FROM transactions 
               WHERE sender_id = %s AND created_at >= %s 
               AND status IN ('completed', 'pending')""",
            (request.user_id, hour_ago), fetch_result=True
        )
        recent_velocity = _first_row(recent_velocity)
        
        # Prepare transaction data for fraud detection
        transaction_data = {
            'amount': amount,
            'hour': now.hour,
            'day_of_week': now.weekday(),
            'date': now.date().isoformat(),
            'recipient': recipient_id,
            'amount_velocity_1h': recent_velocity['amount'] if recent_velocity else 0,
            'transaction_count_1h': recent_velocity['count'] if recent_velocity else 0
        }
        
        # Run fraud detection
        fraud_result = fraud_detector.detect_fraud(transaction_data, user_history)
        
        # Determine transaction status
        if fraud_result['is_fraud']:
            status = 'blocked'
            log_security_event('fraud_detected', 
                f'Transaction blocked due to fraud detection. Score: {fraud_result["fraud_score"]:.2f}',
                request.user_id, 'high'
            )
            
            # Log suspicious transaction
            db_manager.execute_query(
                """INSERT INTO suspicious_transactions 
                   (user_id, amount, fraud_score, risk_factors, flagged_reason)
                   VALUES (%s, %s, %s, %s, %s)""",
                (request.user_id, amount, fraud_result['fraud_score'], 
                 json.dumps(fraud_result['risk_factors']), 'Automated fraud detection')
            )
        else:
            status = 'pending'
        
        # Create transaction record
        transaction_id = db_manager.execute_query(
            """INSERT INTO transactions 
               (sender_id, recipient_id, amount, transaction_type, description, 
                fraud_score, risk_factors, status, transaction_hash)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)""",
            (request.user_id, recipient_id, amount, transaction_type, description,
             fraud_result['fraud_score'], json.dumps(fraud_result['risk_factors']),
             status, hashlib.sha256(f"{request.user_id}{amount}{now.timestamp()}".encode()).hexdigest())
        )
        
        if not transaction_id:
            return jsonify({'error': 'Transaction creation failed'}), 500
        
        # Process transaction if not blocked
        if status == 'pending':
            success = process_transaction(transaction_id, request.user_id, recipient_id, amount)
            if not success:
                return jsonify({'error': 'Transaction processing failed'}), 500
        
        return jsonify({
            'message': 'Transaction created successfully',
            'transaction_id': transaction_id,
            'status': status,
            'fraud_score': fraud_result['fraud_score'],
            'risk_factors': fraud_result['risk_factors']
        }), 201 if status == 'pending' else 202
        
    except Exception as e:
        logger.error(f"Transaction creation error: {e}")
        return jsonify({'error': 'Transaction failed'}), 500

def process_transaction(transaction_id, sender_id, recipient_id, amount):
    """Process a pending transaction"""
    try:
        # Start transaction
        queries = []
        
        # Deduct from sender
        queries.append((
            "UPDATE users SET balance = balance - %s WHERE id = %s AND is_active = TRUE",
            (amount, sender_id)
        ))
        
        # Add to recipient (for transfers)
        if recipient_id:
            queries.append((
                "UPDATE users SET balance = balance + %s WHERE id = %s AND is_active = TRUE",
                (amount, recipient_id)
            ))
        
        # Update transaction status
        queries.append((
            "UPDATE transactions SET status = 'completed', completed_at = %s WHERE id = %s",
            (datetime.datetime.now(), transaction_id)
        ))
        
        success = db_manager.execute_transaction(queries)
        
        if success:
            log_security_event('transaction_completed', 
                f'Transaction {transaction_id} completed successfully', sender_id, 'low')
        else:
            log_security_event('transaction_failed', 
                f'Transaction {transaction_id} failed to process', sender_id, 'medium')
        
        return success
        
    except Exception as e:
        logger.error(f"Transaction processing error: {e}")
        return False

@app.route('/api/transactions', methods=['GET'])
@require_auth
@rate_limit(max_requests=30)
def get_transactions():
    try:
        page = int(request.args.get('page', 1))
        limit = int(request.args.get('limit', 10))
        offset = (page - 1) * limit
        
        transactions = db_manager.execute_query(
            """SELECT t.id, t.amount, t.transaction_type, t.description, t.status,
               t.fraud_score, t.created_at, t.completed_at,
               r.name as recipient_name, r.phone as recipient_phone
               FROM transactions t
               LEFT JOIN users r ON t.recipient_id = r.id
               WHERE t.sender_id = %s
               ORDER BY t.created_at DESC
               LIMIT %s OFFSET %s""",
            (request.user_id, limit, offset), fetch_result=True
        )
        
        total_count = db_manager.execute_query(
            "SELECT COUNT(*) as count FROM transactions WHERE sender_id = %s",
            (request.user_id,), fetch_result=True
        )
        total_count = _first_row(total_count)
        
        return jsonify({
            'transactions': transactions or [],
            'pagination': {
                'page': page,
                'limit': limit,
                'total': total_count['count'] if total_count else 0
            }
        }), 200
        
    except Exception as e:
        logger.error(f"Transactions retrieval error: {e}")
        return jsonify({'error': 'Failed to retrieve transactions'}), 500

@app.route('/api/change-pin', methods=['POST'])
@require_auth
@rate_limit(max_requests=5)
def change_pin():
    try:
        data = request.json
        if not data:
            return jsonify({'error': 'Invalid request data'}), 400
        
        old_pin = data.get('old_pin', '').strip()
        new_pin = data.get('new_pin', '').strip()
        
        if not all([old_pin, new_pin]):
            return jsonify({'error': 'Both old and new PIN are required'}), 400
        
        if not security_manager.validate_pin(new_pin):
            return jsonify({'error': 'New PIN must be exactly 4 digits'}), 400
        
        # Get current PIN hash
        user = db_manager.execute_query(
            "SELECT pin_hash FROM users WHERE id = %s AND is_active = TRUE",
            (request.user_id,), fetch_result=True
        )
        
        if not user:
            return jsonify({'error': 'User not found'}), 404
        
        # Verify old PIN
        if not security_manager.verify_pin(old_pin, user['pin_hash']):
            log_security_event('pin_change_failed', 'Invalid old PIN provided', request.user_id, 'medium')
            return jsonify({'error': 'Invalid old PIN'}), 401
        
        # Update PIN
        new_pin_hash = security_manager.hash_pin(new_pin)
        success = db_manager.execute_query(
            "UPDATE users SET pin_hash = %s WHERE id = %s",
            (new_pin_hash, request.user_id)
        )
        
        if not success:
            return jsonify({'error': 'PIN change failed'}), 500
        
        log_security_event('pin_changed', 'PIN changed successfully', request.user_id, 'low')
        
        return jsonify({'message': 'PIN changed successfully'}), 200
        
    except Exception as e:
        logger.error(f"PIN change error: {e}")
        return jsonify({'error': 'PIN change failed'}), 500

@app.route('/api/security-events', methods=['GET'])
@require_auth
@rate_limit(max_requests=20)
def get_security_events():
    try:
        page = int(request.args.get('page', 1))
        limit = int(request.args.get('limit', 10))
        offset = (page - 1) * limit
        
        events = db_manager.execute_query(
            """SELECT event_type, event_description, severity, ip_address, created_at
               FROM security_events 
               WHERE user_id = %s
               ORDER BY created_at DESC
               LIMIT %s OFFSET %s""",
            (request.user_id, limit, offset), fetch_result=True
        )
        
        return jsonify({'events': events or []}), 200
        
    except Exception as e:
        logger.error(f"Security events retrieval error: {e}")
        return jsonify({'error': 'Failed to retrieve security events'}), 500

@app.route('/api/system-status', methods=['GET'])
@require_auth
def get_system_status():
    """Get system status and statistics (admin functionality)"""
    try:
        # Basic system stats
        total_users = db_manager.execute_query(
            "SELECT COUNT(*) as count FROM users", fetch_result=True
        )
        
        total_transactions = db_manager.execute_query(
            "SELECT COUNT(*) as count FROM transactions", fetch_result=True
        )
        
        blocked_transactions = db_manager.execute_query(
            "SELECT COUNT(*) as count FROM transactions WHERE status = 'blocked'",
            fetch_result=True
        )
        
        suspicious_count = db_manager.execute_query(
            "SELECT COUNT(*) as count FROM suspicious_transactions WHERE investigation_status = 'pending'",
            fetch_result=True
        )
        
        return jsonify({
            'system_status': 'operational',
            'statistics': {
                'total_users': total_users['count'] if total_users else 0,
                'total_transactions': total_transactions['count'] if total_transactions else 0,
                'blocked_transactions': blocked_transactions['count'] if blocked_transactions else 0,
                'pending_investigations': suspicious_count['count'] if suspicious_count else 0
            },
            'fraud_detection': {
                'model_trained': fraud_detector.is_trained,
                'fraud_threshold': config.FRAUD_THRESHOLD
            }
        }), 200
        
    except Exception as e:
        logger.error(f"System status error: {e}")
        return jsonify({'error': 'Failed to retrieve system status'}), 500

# Minimal fraud stats endpoint used by frontend
@app.route('/api/fraud-stats', methods=['GET'])
@require_auth
def fraud_stats():
    try:
        # Compute simple stats for the last 30 days
        totals = db_manager.execute_query(
            """SELECT 
                   COUNT(*) as total_transactions,
                   AVG(fraud_score) as avg_fraud_score
               FROM transactions
               WHERE created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)""",
            fetch_result=True
        )
        totals = _first_row(totals)

        user_totals = db_manager.execute_query(
            """SELECT 
                   COUNT(*) as user_transactions,
                   AVG(fraud_score) as user_avg_fraud_score
               FROM transactions
               WHERE sender_id = %s AND created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)""",
            (request.user_id,), fetch_result=True
        )
        user_totals = _first_row(user_totals)

        total_tx = totals['total_transactions'] if totals else 0
        avg_score = float(totals['avg_fraud_score'] or 0) if totals else 0.0

        return jsonify({
            'fraud_rate': round(avg_score * 100, 2),
            'total_transactions_30d': total_tx,
            'user_stats': {
                'transactions_30d': user_totals['user_transactions'] if user_totals else 0,
                'avg_fraud_score': round(float(user_totals['user_avg_fraud_score'] or 0), 3)
            }
        }), 200
    except Exception as e:
        logger.error(f"Fraud stats error: {e}")
        return jsonify({'fraud_rate': 0, 'total_transactions_30d': 0, 'user_stats': {}}), 200

# Error handlers
@app.errorhandler(404)
def not_found(error):
    return jsonify({'error': 'Endpoint not found'}), 404

@app.errorhandler(405)
def method_not_allowed(error):
    return jsonify({'error': 'Method not allowed'}), 405

@app.errorhandler(500)
def internal_error(error):
    logger.error(f"Internal server error: {error}")
    return jsonify({'error': 'Internal server error'}), 500

def initialize_application():
    """Initialize the application with proper error handling"""
    logger.info("Initializing Rural Banking Security Framework...")
    
    # Test database connection
    test_conn = db_manager.get_connection()
    if test_conn:
        logger.info("Database connection established successfully")
        db_manager.return_connection(test_conn)
        return True
    else:
        logger.error("Failed to initialize application - Database connection failed")
        return False

if __name__ == '__main__':
    if initialize_application():
        logger.info("Starting Rural Banking Security Framework...")
        app.run(
            host='0.0.0.0',
            port=5000,
            debug=False,  # Set to False in production
            threaded=True
        )
    else:
        logger.error("Failed to initialize application")