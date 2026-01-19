/**
 * Database Initialization Script
 * Usage: node scripts/init-db.js
 */
const fs = require('fs');
const path = require('path');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
require('dotenv').config({ path: path.join(__dirname, '..', '.env') });

const schemaPath = path.join(__dirname, '..', 'database', 'schema.sql');

const pool = new Pool({
    user: process.env.DB_USER,
    host: process.env.DB_HOST,
    database: process.env.DB_DATABASE,
    password: process.env.DB_PASSWORD,
    port: process.env.DB_PORT,
});

async function initDb() {
    const client = await pool.connect();
    try {
        console.log('🔌 Connected to database...');

        // 1. Read and Execute Schema
        const schemaSql = fs.readFileSync(schemaPath, 'utf8');
        console.log('📄 Running schema.sql...');
        await client.query(schemaSql);
        console.log('✅ Tables created successfully.');

        // 2. Seed Initial Admin User
        const adminEmail = 'admin@echomart.com';
        const adminPassword = 'adminpassword123'; // Change this immediately after login!
        
        // Check if admin exists
        const checkRes = await client.query('SELECT * FROM admins WHERE email = $1', [adminEmail]);
        
        if (checkRes.rows.length === 0) {
            console.log('👤 Creating default admin user...');
            const hashedPassword = await bcrypt.hash(adminPassword, 10);
            const adminId = `admin-${Date.now()}`;
            
            await client.query(
                'INSERT INTO admins (id, email, password) VALUES ($1, $2, $3)',
                [adminId, adminEmail, hashedPassword]
            );
            console.log(`✅ Admin created: ${adminEmail} / ${adminPassword}`);
        } else {
            console.log('ℹ️  Admin user already exists. Skipping.');
        }

    } catch (err) {
        console.error('❌ Database initialization failed:', err);
    } finally {
        client.release();
        await pool.end();
        process.exit();
    }
}

initDb();