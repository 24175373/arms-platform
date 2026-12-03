-- New reproducible hardened seed. The original evaluation used a manual password update.
CREATE DATABASE IF NOT EXISTS armsdb;
USE armsdb;

CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) NOT NULL,
    password VARCHAR(100) NOT NULL,
    role VARCHAR(20) NOT NULL DEFAULT 'user'
);

CREATE TABLE IF NOT EXISTS documents (
    id INT AUTO_INCREMENT PRIMARY KEY,
    title VARCHAR(200) NOT NULL,
    classification VARCHAR(50) NOT NULL DEFAULT 'internal',
    content TEXT
);

INSERT INTO users (username, password, role) VALUES
    ('admin', 'X9#mK2!pQr7v', 'admin'),
    ('jsmith', 'password1', 'user'),
    ('mwilson', 'password2', 'user'),
    ('analyst', 'analyst99', 'analyst');

INSERT INTO documents (title, classification, content) VALUES
    ('Q4 Financial Report', 'confidential', 'Revenue figures for Q4 2025...'),
    ('Employee Handbook', 'internal', 'Company policies and procedures...'),
    ('Client Contact List', 'restricted', 'Client names, emails, phone numbers...'),
    ('IT Security Policy', 'public', 'Security guidelines for all staff...'),
    ('Board Meeting Minutes', 'confidential', 'Strategic decisions from board meeting...');
