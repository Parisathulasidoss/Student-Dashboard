# setup_database.py
import mysql.connector
from mysql.connector import Error
import os

def setup_database():
    try:
        # Connect to MySQL without specifying database
        connection = mysql.connector.connect(
            host='localhost',
            user='banking',  # Your MySQL root user
            password='parisasanjay'  # Your MySQL root password
        )
        
        cursor = connection.cursor()
        
        # Create database
        cursor.execute("CREATE DATABASE IF NOT EXISTS rural_banking")
        print("Database 'rural_banking' created successfully")
        
        # Create user if it doesn't exist (optional)
        try:
            cursor.execute("CREATE USER IF NOT EXISTS 'root'@'localhost' IDENTIFIED BY 'parisasanjay'")
            cursor.execute("GRANT ALL PRIVILEGES ON rural_banking.* TO 'banking'")
            cursor.execute("FLUSH PRIVILEGES")
            print("User configured successfully")
        except:
            print("Using existing user")
        
        connection.commit()
        cursor.close()
        connection.close()
        
        print("Database setup completed successfully!")
        return True
        
    except Error as e:
        print(f"Database setup failed: {e}")
        return False

if __name__ == "__main__":
    setup_database()